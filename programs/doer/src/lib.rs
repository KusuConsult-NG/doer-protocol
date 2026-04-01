#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use authority::program::Authority;
use authority::{ExecutorAuthorization, UserAuthority};
use anchor_spl::token::{self, Token, TokenAccount, Mint, Transfer};

pub mod fee_classification;

pub mod constants {
    use anchor_lang::prelude::*;
    use solana_program::pubkey;
    pub const DOER_TREASURY_PUBKEY: Pubkey = pubkey!("5zgMLFm6U7vWGFUB497CdowTFQXP91RwaNmaYvAbxjW4");
}

#[cfg(not(feature = "no-entrypoint"))]
use solana_security_txt::security_txt;

#[cfg(not(feature = "no-entrypoint"))]
security_txt! {
    name: "DOER Protocol - Doer Program",
    project_url: "https://github.com/kusuconsulting/doer",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/kusuconsulting/doer/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/kusuconsulting/doer"
}

declare_id!("BDzvmzsg3V53Rc1qXUqXsh9AuBk1pD8abRFxUgmxxhHQ");

#[program]
pub mod doer {
    use super::*;

    /// Create a new Immutable Doer Policy.
    /// Acts as "Sign Once, Execute Many".
    pub fn create_doer(
        ctx: Context<CreateDoer>,
        doer_id: Vec<u8>,
        allowed_actions: Vec<u8>, // Enum mapping
        allowed_assets: Vec<Pubkey>,
        max_amount_per_exec: u64,
        frequency_limit: i64, // Seconds between executions
        expiry: i64,
    ) -> Result<()> {
        require!(doer_id.len() <= 32, DoerError::InvalidId);

        let doer = &mut ctx.accounts.doer;
        doer.doer_id = doer_id.clone();
        doer.user_pubkey = ctx.accounts.user.key();
        doer.allowed_action_types = allowed_actions;
        doer.allowed_assets = allowed_assets;
        doer.max_amount_per_execution = max_amount_per_exec;
        doer.frequency_limit = frequency_limit;
        doer.expiry_timestamp = expiry;
        doer.automation_enabled = true; // Default to true, can be toggled
        doer.doer_version = 1;

        // Initialize Usage
        let usage = &mut ctx.accounts.doer_usage;
        usage.execution_count = 0;
        usage.total_amount_executed = 0;
        usage.last_execution_timestamp = 0;

        emit!(DoerCreated {
            user: ctx.accounts.user.key(),
            doer_id,
        });

        Ok(())
    }

    /// FIX HIGH-004: Update existing DoerPolicy without recreating
    pub fn update_doer(
        ctx: Context<UpdateDoer>,
        new_daily_spend_limit: Option<u64>,
        new_expiry: Option<i64>,
    ) -> Result<()> {
        let doer = &mut ctx.accounts.doer;
        let clock = Clock::get()?;

        // Only the user who created the doer can update it
        require!(
            ctx.accounts.user.key() == doer.user_pubkey,
            DoerError::Unauthorized
        );

        // Update max amount per execution if provided
        if let Some(limit) = new_daily_spend_limit {
            doer.max_amount_per_execution = limit;
            msg!("✅ Updated max amount per execution to: {}", limit);
        }

        // Update expiry if provided
        if let Some(expiry) = new_expiry {
            require!(expiry > clock.unix_timestamp, DoerError::InvalidExpiry);
            doer.expiry_timestamp = expiry;
            msg!("✅ Updated expiry to: {}", expiry);
        }

        emit!(DoerUpdated {
            user: ctx.accounts.user.key(),
            doer_id: doer.doer_id.clone(),
            new_spend_limit: new_daily_spend_limit,
            new_expiry,
        });

        Ok(())
    }

    /// Toggle policy automation on/off
    pub fn toggle_policy(ctx: Context<ToggleDoer>) -> Result<()> {
        let doer = &mut ctx.accounts.doer;

        // Only the user who created the doer can toggle it
        require!(
            ctx.accounts.user.key() == doer.user_pubkey,
            DoerError::Unauthorized
        );

        // Toggle automation
        doer.automation_enabled = !doer.automation_enabled;

        msg!(
            "✅ Policy automation toggled to: {}",
            doer.automation_enabled
        );

        emit!(DoerToggled {
            user: ctx.accounts.user.key(),
            doer_id: doer.doer_id.clone(),
            enabled: doer.automation_enabled,
        });

        Ok(())
    }

    /// CPI Endpoint: Called by Executors to validate permission.
    /// Checks:
    /// 1. Executor is authorized (via Authority program state)
    /// 2. Doer is valid and allows this action
    /// 3. Usage limits (frequency/volume) are respected
    pub fn validate_and_update_usage(
        ctx: Context<ValidateUsage>,
        amount: u64,
        action_type: u8,
        asset: Pubkey, // FIX: Removed underscore prefix
    ) -> Result<()> {
        let doer = &ctx.accounts.doer;
        let usage = &mut ctx.accounts.doer_usage;
        let executor_auth = &ctx.accounts.executor_authorization;
        let user_authority = &ctx.accounts.user_authority; // FIX CL-002: Added for emergency pause
        let clock = Clock::get()?;

        // 0. Check Emergency Pause (FIX CL-002)
        require!(
            !user_authority.emergency_pause,
            DoerError::EmergencyPauseActive
        );

        // 0b. FIX CRIT-001: Check Session Expiry
        require!(
            clock.unix_timestamp < user_authority.session_expiry_timestamp,
            DoerError::SessionExpired
        );

        // 1. Check Expiry
        require!(
            clock.unix_timestamp < doer.expiry_timestamp,
            DoerError::DoerExpired
        );
        require!(
            clock.unix_timestamp < executor_auth.expiry_timestamp,
            DoerError::ExecutorExpired
        );
        require!(!executor_auth.revoked, DoerError::ExecutorRevoked);

        // 2. Check Action Allowed
        require!(
            doer.allowed_action_types.contains(&action_type),
            DoerError::ActionNotAllowed
        );

        // 2b. Check Asset Whitelist (FIX SC-001)
        if !doer.allowed_assets.is_empty() {
            require!(
                doer.allowed_assets.contains(&asset),
                DoerError::AssetNotAllowed
            );
        }

        // 3. Check Frequency (Cooldown)
        if doer.frequency_limit > 0 {
            let time_since_last = clock.unix_timestamp - usage.last_execution_timestamp;
            require!(
                time_since_last >= doer.frequency_limit,
                DoerError::FrequencyLimitExceeded
            );
        }

        // 4. Check Amount Limits
        require!(
            amount <= doer.max_amount_per_execution,
            DoerError::AmountLimitExceeded
        );

        // 5. Update Usage (FIX SC-003: Use checked arithmetic)
        usage.execution_count = usage
            .execution_count
            .checked_add(1)
            .ok_or(DoerError::OverflowError)?;
        usage.total_amount_executed = usage
            .total_amount_executed
            .checked_add(amount)
            .ok_or(DoerError::OverflowError)?;
        usage.last_execution_timestamp = clock.unix_timestamp;

        Ok(())
    }

    /// Task Module: Create a new bounty/task
    pub fn create_task(
        ctx: Context<CreateTaskContext>,
        task_id: [u8; 32],
        reward_amount: u64,
        deadline: i64,
        max_workers: u8,
        task_metadata_uri: String,
    ) -> Result<()> {

        let task = &mut ctx.accounts.task;
        task.task_id = task_id;        // persist the canonical ID (also used as PDA seed)
        task.creator = ctx.accounts.creator.key();
        task.reward_mint = ctx.accounts.reward_mint.key();
        task.reward_amount = reward_amount;
        task.deadline = deadline;
        task.max_workers = max_workers;
        task.completed_workers = 0;
        task.task_metadata_uri = task_metadata_uri;

        // Transfer reward tokens from creator to vault (reward_amount * max_workers to fully fund)
        let total_reward = reward_amount.checked_mul(max_workers as u64).ok_or(DoerError::OverflowError)?;

        // Manually Initialize Token Account Vault to avoid try_accounts macro stack explosion
        let cpi_accounts_init = anchor_spl::token::InitializeAccount {
            account: ctx.accounts.reward_vault.to_account_info(),
            mint: ctx.accounts.reward_mint.to_account_info(),
            authority: ctx.accounts.reward_vault.to_account_info(),
            rent: ctx.accounts.rent.to_account_info(),
        };
        let cpi_ctx_init = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts_init);
        anchor_spl::token::initialize_account(cpi_ctx_init)?;

        transfer_funds(
            ctx.accounts.creator_token_account.to_account_info(),
            ctx.accounts.reward_vault.to_account_info(),
            ctx.accounts.creator.to_account_info(),
            ctx.accounts.token_program.to_account_info(),
            total_reward,
        )?;

        emit!(TaskCreated {
            task: task.key(),
            creator: task.creator,
            reward_amount,
            max_workers,
        });

        Ok(())
    }

    /// Task Module: Worker submits completion proof
    pub fn submit_work(
        ctx: Context<SubmitWorkContext>,
        proof_uri: String,
    ) -> Result<()> {
        let submission = &mut ctx.accounts.submission;
        let task = &ctx.accounts.task;
        let clock = Clock::get()?;

        require!(clock.unix_timestamp <= task.deadline, DoerError::TaskExpired);
        require!(task.completed_workers < task.max_workers, DoerError::TaskFull);

        submission.worker = ctx.accounts.worker.key();
        submission.task = task.key();
        submission.proof_uri = proof_uri;
        submission.verified = false;

        emit!(WorkSubmitted {
            task: task.key(),
            worker: submission.worker,
            submission: submission.key(),
        });

        Ok(())
    }

    /// Task Module: Task creator verifies work
    pub fn verify_work(
        ctx: Context<VerifyWorkContext>,
    ) -> Result<()> {
        let submission = &mut ctx.accounts.submission;
        let task = &mut ctx.accounts.task;
        let reputation = &mut ctx.accounts.reputation;

        require!(ctx.accounts.creator.key() == task.creator, DoerError::Unauthorized);
        require!(!submission.verified, DoerError::AlreadyVerified);

        submission.verified = true;
        task.completed_workers = task.completed_workers.checked_add(1).ok_or(DoerError::OverflowError)?;

        reputation.worker = submission.worker;
        reputation.tasks_completed = reputation.tasks_completed.checked_add(1).ok_or(DoerError::OverflowError)?;
        reputation.total_earned = reputation.total_earned.checked_add(task.reward_amount).ok_or(DoerError::OverflowError)?;

        emit!(WorkVerified {
            task: task.key(),
            worker: submission.worker,
            submission: submission.key(),
        });

        Ok(())
    }

    /// Task Module: Worker claims reward (deducts 2% DOER platform fee)
    pub fn claim_reward(
        ctx: Context<ClaimRewardContext>,
    ) -> Result<()> {
        let submission = &ctx.accounts.submission;
        let task = &ctx.accounts.task;
        require!(submission.verified, DoerError::NotVerified);

        let reward = task.reward_amount;
        let fee = reward.checked_mul(2).unwrap() / 100;
        let payout = reward.checked_sub(fee).unwrap();

        let task_key = task.key();
        let bump = ctx.bumps.reward_vault;
        let seeds = &[b"reward_vault", task_key.as_ref(), &[bump]];
        let signer = &[&seeds[..]];

        let cpi_program = ctx.accounts.token_program.to_account_info();

        // 1. Transfer to Worker
        let cpi_accounts_worker = Transfer {
            from: ctx.accounts.reward_vault.to_account_info(),
            to: ctx.accounts.worker_token_account.to_account_info(),
            authority: ctx.accounts.reward_vault.to_account_info(),
        };
        let cpi_ctx_worker = CpiContext::new_with_signer(cpi_program.clone(), cpi_accounts_worker, signer);
        token::transfer(cpi_ctx_worker, payout)?;

        // 2. Transfer 2% Fee to Treasury
        if fee > 0 {
            let cpi_accounts_fee = Transfer {
                from: ctx.accounts.reward_vault.to_account_info(),
                to: ctx.accounts.treasury_token_account.to_account_info(),
                authority: ctx.accounts.reward_vault.to_account_info(),
            };
            let cpi_ctx_fee = CpiContext::new_with_signer(cpi_program, cpi_accounts_fee, signer);
            token::transfer(cpi_ctx_fee, fee)?;
        }

        emit!(RewardClaimed {
            task: task.key(),
            worker: submission.worker,
            amount: payout,
            fee: fee,
        });

        Ok(())
    }

    /// On-Chain Resume: Mint a permanent attestation credential after work is verified.
    /// Creates a ContributionAttestation PDA — an immutable, wallet-linked proof
    /// that the worker completed this specific task.
    pub fn mint_attestation(
        ctx: Context<MintAttestationContext>,
        dao_name: String,
        task_title: String,
        reward_token: String,
        difficulty: u8,
        proof_uri: String,
    ) -> Result<()> {
        let submission = &ctx.accounts.submission;
        let task = &ctx.accounts.task;
        let clock = Clock::get()?;

        // Only the task creator can mint attestations
        require!(
            ctx.accounts.creator.key() == task.creator,
            DoerError::Unauthorized
        );

        // Submission must be verified
        require!(submission.verified, DoerError::NotVerified);

        // Validate string lengths
        require!(dao_name.len() <= 64, DoerError::StringTooLong);
        require!(task_title.len() <= 128, DoerError::StringTooLong);
        require!(reward_token.len() <= 8, DoerError::StringTooLong);
        require!(proof_uri.len() <= 200, DoerError::StringTooLong);
        require!(difficulty <= 2, DoerError::InvalidDifficulty);

        let attestation = &mut ctx.accounts.attestation;
        attestation.worker = submission.worker;
        attestation.task = task.key();
        attestation.dao_name = dao_name;
        attestation.task_title = task_title;
        attestation.reward_amount = task.reward_amount;
        attestation.reward_token = reward_token;
        attestation.difficulty = difficulty;
        attestation.verified_at = clock.unix_timestamp;
        attestation.proof_uri = proof_uri;

        emit!(AttestationMinted {
            worker: submission.worker,
            task: task.key(),
            attestation: attestation.key(),
            verified_at: clock.unix_timestamp,
        });

        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(doer_id: Vec<u8>)]
pub struct CreateDoer<'info> {
    #[account(
        init,
        seeds = [b"doer", user.key().as_ref(), doer_id.as_ref()],
        bump,
        payer = user,
        space = 8 + 32 + 32 + 64 + 320 + 8 + 8 + 8 + 1 + 1 + 200 // Approx size
    )]
    pub doer: Account<'info, DoerPolicy>,

    #[account(
        init,
        seeds = [b"doer_usage", doer.key().as_ref()],
        bump,
        payer = user,
        space = 8 + 8 + 8 + 8 + 8
    )]
    pub doer_usage: Account<'info, DoerUsage>,

    #[account(mut)]
    pub user: Signer<'info>,

    #[account(
        seeds = [b"authority", user.key().as_ref()],
        bump,
        seeds::program = authority_program.key()
    )]
    pub user_authority: Account<'info, UserAuthority>,

    pub authority_program: Program<'info, Authority>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ValidateUsage<'info> {
    #[account(
        seeds = [b"doer", doer.user_pubkey.as_ref(), doer.doer_id.as_ref()],
        bump
    )]
    pub doer: Account<'info, DoerPolicy>,

    #[account(
        mut,
        seeds = [b"doer_usage", doer.key().as_ref()],
        bump
    )]
    pub doer_usage: Account<'info, DoerUsage>,

    /// CHECK: Loaded from Authority Program, manually verified by constraint or cpi
    #[account(
        owner = authority_program.key()
    )]
    pub executor_authorization: Account<'info, ExecutorAuthorization>,

    // FIX CL-002: Add UserAuthority to validate emergency pause
    #[account(
        seeds = [b"authority", doer.user_pubkey.as_ref()],
        bump,
        seeds::program = authority_program.key()
    )]
    pub user_authority: Account<'info, UserAuthority>,

    pub authority_program: Program<'info, Authority>,
}

/// FIX HIGH-004: Context for updating DoerPolicy
#[derive(Accounts)]
pub struct UpdateDoer<'info> {
    #[account(mut)]
    pub user: Signer<'info>,

    // SECURITY FIX: constraint ensures the signer owns this DoerPolicy.
    // Without this, ANY signer could pass any user's doer PDA and mutate
    // their spend limits or expiry — effectively DoS-ing their automation.
    #[account(
        mut,
        constraint = doer.user_pubkey == user.key() @ DoerError::Unauthorized
    )]
    pub doer: Account<'info, DoerPolicy>,
}

/// Context for toggling DoerPolicy automation
#[derive(Accounts)]
pub struct ToggleDoer<'info> {
    #[account(mut)]
    pub user: Signer<'info>,

    // SECURITY FIX: same ownership constraint as UpdateDoer.
    // Without this, any signer could toggle another user's automation on/off.
    #[account(
        mut,
        constraint = doer.user_pubkey == user.key() @ DoerError::Unauthorized
    )]
    pub doer: Account<'info, DoerPolicy>,
}

// ---------------------------------------------------------------------------------
// HELPERS
// ---------------------------------------------------------------------------------

#[inline(never)]
fn transfer_funds<'info>(
    from: AccountInfo<'info>,
    to: AccountInfo<'info>,
    authority: AccountInfo<'info>,
    token_program: AccountInfo<'info>,
    amount: u64,
) -> Result<()> {
    let cpi_accounts = Transfer {
        from,
        to,
        authority,
    };
    let cpi_ctx = CpiContext::new(token_program, cpi_accounts);
    token::transfer(cpi_ctx, amount)
}

// ---------------------------------------------------------------------------------
// TASK CONTEXTS
// ---------------------------------------------------------------------------------

#[derive(Accounts)]
#[instruction(task_id: [u8; 32])]
pub struct CreateTaskContext<'info> {
    #[account(
        init,
        seeds = [b"task", creator.key().as_ref(), task_id.as_ref()],
        bump,
        payer = creator,
        space = 8 + 32 + 32 + 8 + 8 + 1 + 1 + 200 // task_metadata_uri space
    )]
    pub task: Box<Account<'info, TaskAccount>>,

    pub reward_mint: Box<Account<'info, Mint>>,

    #[account(
        init,
        seeds = [b"reward_vault", task.key().as_ref()],
        bump,
        payer = creator,
        space = 165,
        owner = token_program.key()
    )]
    /// CHECK: SPL Token Init CPI resolves validation
    pub reward_vault: UncheckedAccount<'info>,

    #[account(mut)]
    pub creator_token_account: Box<Account<'info, TokenAccount>>,

    #[account(mut)]
    pub creator: Signer<'info>,

    pub system_program: Program<'info, System>,
    pub token_program: Program<'info, Token>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct SubmitWorkContext<'info> {
    #[account(mut)]
    pub task: Account<'info, TaskAccount>,

    #[account(
        init,
        seeds = [b"submission", task.key().as_ref(), worker.key().as_ref()],
        bump,
        payer = worker,
        space = 8 + 32 + 32 + 200 + 1 // proof_uri space
    )]
    pub submission: Account<'info, WorkerSubmission>,

    #[account(mut)]
    pub worker: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VerifyWorkContext<'info> {
    #[account(mut)]
    pub task: Account<'info, TaskAccount>,

    #[account(mut)]
    pub submission: Account<'info, WorkerSubmission>,

    #[account(
        init_if_needed,
        seeds = [b"reputation", submission.worker.as_ref()],
        bump,
        payer = creator,
        space = 8 + 32 + 4 + 4 + 8
    )]
    pub reputation: Account<'info, WorkerReputation>,

    #[account(mut)]
    pub creator: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClaimRewardContext<'info> {
    #[account(mut)]
    pub task: Account<'info, TaskAccount>,

    #[account(mut)]
    pub submission: Account<'info, WorkerSubmission>,

    /// CHECK: Information verified implicitly, payout sent to their token account
    #[account(mut, address = submission.worker)]
    pub worker: AccountInfo<'info>,

    #[account(mut)]
    pub worker_token_account: Account<'info, TokenAccount>,

    #[account(
        mut,
        seeds = [b"reward_vault", task.key().as_ref()],
        bump,
    )]
    pub reward_vault: Account<'info, TokenAccount>,

    #[account(
        mut,
        constraint = treasury_token_account.owner == constants::DOER_TREASURY_PUBKEY @ DoerError::InvalidTreasury
    )]
    pub treasury_token_account: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct MintAttestationContext<'info> {
    #[account(mut)]
    pub task: Account<'info, TaskAccount>,

    #[account(
        constraint = submission.verified == true @ DoerError::NotVerified,
        constraint = submission.task == task.key() @ DoerError::TaskMismatch
    )]
    pub submission: Account<'info, WorkerSubmission>,

    #[account(
        init,
        seeds = [b"attestation", submission.worker.as_ref(), task.key().as_ref()],
        bump,
        payer = creator,
        space = 8 + 32 + 32 + (4 + 64) + (4 + 128) + 8 + (4 + 8) + 1 + 8 + (4 + 200)
    )]
    pub attestation: Account<'info, ContributionAttestation>,

    #[account(
        mut,
        constraint = creator.key() == task.creator @ DoerError::Unauthorized
    )]
    pub creator: Signer<'info>,

    pub system_program: Program<'info, System>,
}

// ---------------------------------------------------------------------------------
// DOER STATE
// -----------------------------------------------------------------------------

#[account]
pub struct DoerPolicy {
    pub doer_id: Vec<u8>,
    pub user_pubkey: Pubkey,
    pub allowed_action_types: Vec<u8>,
    pub allowed_assets: Vec<Pubkey>,
    pub max_amount_per_execution: u64,
    pub frequency_limit: i64,
    pub expiry_timestamp: i64,
    pub automation_enabled: bool,
    pub doer_version: u8,
}

#[account]
pub struct DoerUsage {
    pub execution_count: u64,
    pub total_amount_executed: u64,
    pub last_execution_timestamp: i64,
}

// ---------------------------------------------------------------------------------
// TASK STATE
// ---------------------------------------------------------------------------------

#[account]
pub struct TaskAccount {
    pub task_id: [u8; 32],  // canonical task identifier (mirrors PDA seed)
    pub creator: Pubkey,
    pub reward_mint: Pubkey,
    pub reward_amount: u64,
    pub deadline: i64,
    pub max_workers: u8,
    pub completed_workers: u8,
    pub task_metadata_uri: String,
}

#[account]
pub struct WorkerSubmission {
    pub worker: Pubkey,
    pub task: Pubkey,
    pub proof_uri: String,
    pub verified: bool,
}

#[account]
pub struct WorkerReputation {
    pub worker: Pubkey,
    pub tasks_completed: u32,
    pub tasks_failed: u32,
    pub total_earned: u64,
}

/// On-Chain Resume Entry — permanent, immutable attestation of a completed task.
/// PDA seeds: ["attestation", worker_pubkey, task_pubkey]
#[account]
pub struct ContributionAttestation {
    pub worker: Pubkey,          // 32
    pub task: Pubkey,            // 32
    pub dao_name: String,        // 4 + up to 64
    pub task_title: String,      // 4 + up to 128
    pub reward_amount: u64,      // 8
    pub reward_token: String,    // 4 + up to 8
    pub difficulty: u8,          // 1 (0=Beginner, 1=Intermediate, 2=Advanced)
    pub verified_at: i64,        // 8
    pub proof_uri: String,       // 4 + up to 200
}

#[error_code]
pub enum DoerError {
    #[msg("Mandate expired. Please renew your Doer.")]
    DoerExpired,
    #[msg("Executor authorization expired.")]
    ExecutorExpired,
    #[msg("Executor has been revoked.")]
    ExecutorRevoked,
    #[msg("Action type not allowed by this Doer.")]
    ActionNotAllowed,
    #[msg("Frequency limit exceeded. Too soon since last execution.")]
    FrequencyLimitExceeded,
    #[msg("Amount exceeds max_amount_per_execution.")]
    AmountLimitExceeded,
    #[msg("Arithmetic overflow detected.")]
    OverflowError,
    #[msg("Emergency pause is active. All operations blocked.")]
    EmergencyPauseActive,
    #[msg("Asset is not in the allowed assets list.")]
    AssetNotAllowed,
    #[msg("Session has expired. Please re-authenticate.")]
    SessionExpired,
    #[msg("Unauthorized: Only the doer creator can update it")] // FIX HIGH-004
    Unauthorized,
    #[msg("Invalid expiry: Must be in the future")] // FIX HIGH-004
    InvalidExpiry,
    #[msg("Invalid Doer ID. Must be <= 32 bytes.")]
    InvalidId,
    #[msg("Task has expired.")]
    TaskExpired,
    #[msg("Task worker limit reached.")]
    TaskFull,
    #[msg("Already verified.")]
    AlreadyVerified,
    #[msg("Not verified.")]
    NotVerified,
    #[msg("Invalid Treasury Token Account owner.")]
    InvalidTreasury,
    #[msg("String exceeds maximum allowed length.")]
    StringTooLong,
    #[msg("Invalid difficulty level (must be 0-2).")]
    InvalidDifficulty,
    #[msg("Submission task does not match provided task.")]
    TaskMismatch,
    #[msg("Attestation already minted for this submission.")]
    AttestationAlreadyExists,
}

#[event]
pub struct DoerCreated {
    pub user: Pubkey,
    pub doer_id: Vec<u8>,
}

/// FIX HIGH-004: Event emitted when DoerPolicy is updated
#[event]
pub struct DoerUpdated {
    pub user: Pubkey,
    pub doer_id: Vec<u8>,
    pub new_spend_limit: Option<u64>,
    pub new_expiry: Option<i64>,
}

/// Event emitted when DoerPolicy automation is toggled
#[event]
pub struct DoerToggled {
    pub user: Pubkey,
    pub doer_id: Vec<u8>,
    pub enabled: bool,
}

// ---------------------------------------------------------------------------------
// TASK EVENTS
// ---------------------------------------------------------------------------------

#[event]
pub struct TaskCreated {
    pub task: Pubkey,
    pub creator: Pubkey,
    pub reward_amount: u64,
    pub max_workers: u8,
}

#[event]
pub struct WorkSubmitted {
    pub task: Pubkey,
    pub worker: Pubkey,
    pub submission: Pubkey,
}

#[event]
pub struct WorkVerified {
    pub task: Pubkey,
    pub worker: Pubkey,
    pub submission: Pubkey,
}

#[event]
pub struct RewardClaimed {
    pub task: Pubkey,
    pub worker: Pubkey,
    pub amount: u64,
    pub fee: u64,
}

#[event]
pub struct AttestationMinted {
    pub worker: Pubkey,
    pub task: Pubkey,
    pub attestation: Pubkey,
    pub verified_at: i64,
}
