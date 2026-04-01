#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use authority; // FIX HIGH-001: Import authority for User Authority

#[cfg(not(feature = "no-entrypoint"))]
use solana_security_txt::security_txt;

#[cfg(not(feature = "no-entrypoint"))]
security_txt! {
    name: "DOER Protocol - Fee Vault",
    project_url: "https://github.com/kusuconsulting/doer",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/kusuconsulting/doer/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/kusuconsulting/doer"
}

declare_id!("3wQq5W57c5ZqcAwAubkUGipL16PB3NPdNeP23PbdTCaN");

#[program]
pub mod protocol_fee_vault {
    use super::*;

    /// Initialize the global protocol fee vault (one-time setup)
    pub fn initialize_vault(ctx: Context<InitializeVault>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.authority = ctx.accounts.governance_authority.key();
        vault.total_collected = 0;
        vault.total_withdrawals = 0;
        vault.withdrawal_queue = Vec::new();
        vault.bump = ctx.bumps.vault;

        msg!("✅ Protocol Fee Vault initialized");
        msg!("   Authority: {}", vault.authority);

        Ok(())
    }

    /// Collect fee from executor (called during transaction execution)
    /// This is the core atomic fee collection mechanism
    pub fn collect_fee(
        ctx: Context<CollectFee>,
        amount: u64,
        classification: u8, // 0=Simple, 1=Standard, 2=Complex
    ) -> Result<()> {
        // FIX HIGH-001: Check emergency pause before collecting fees
        require!(
            !ctx.accounts.user_authority.emergency_pause,
            ErrorCode::EmergencyPaused
        );

        // Transfer SOL from user to vault
        let cpi_context = CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            anchor_lang::system_program::Transfer {
                from: ctx.accounts.payer.to_account_info(),
                to: ctx.accounts.vault.to_account_info(),
            },
        );
        anchor_lang::system_program::transfer(cpi_context, amount)?;

        // Update accounting
        let vault = &mut ctx.accounts.vault;
        vault.total_collected = vault
            .total_collected
            .checked_add(amount)
            .ok_or(ErrorCode::Overflow)?;

        msg!(
            "💰 Fee collected: {} lamports (class={})",
            amount,
            classification
        );

        Ok(())
    }

    /// Request withdrawal (governance only)
    /// FIX CRIT-002: First approver is tracked in bitmap
    pub fn request_withdrawal(
        ctx: Context<RequestWithdrawal>,
        amount: u64,
        destination: Pubkey,
        approver_index: u8, // Which of the 5 multisig members is requesting (0-4)
    ) -> Result<()> {
        let vault = &mut ctx.accounts.vault;

        require!(
            ctx.accounts.authority.key() == vault.authority,
            ErrorCode::Unauthorized
        );

        require!(approver_index < 5, ErrorCode::InvalidApproverIndex);

        let available_balance = vault
            .total_collected
            .checked_sub(vault.total_withdrawals)
            .ok_or(ErrorCode::Overflow)?;

        require!(amount <= available_balance, ErrorCode::InsufficientBalance);

        let mut approval_bitmap = [false; 5];
        approval_bitmap[approver_index as usize] = true;

        let request = WithdrawalRequest {
            amount,
            destination,
            requested_at: Clock::get()?.unix_timestamp,
            approval_bitmap, // Track which signers approved
            executed: false,
        };

        vault.withdrawal_queue.push(request);

        msg!(
            "📝 Withdrawal requested: {} lamports to {} (approver {})",
            amount,
            destination,
            approver_index
        );

        Ok(())
    }

    /// Approve withdrawal (multisig approver)
    /// FIX CRIT-002: Check if approver already approved using bitmap
    pub fn approve_withdrawal(
        ctx: Context<ApproveWithdrawal>,
        request_index: u8,
        approver_index: u8, // Which of the 5 multisig members is approving (0-4)
    ) -> Result<()> {
        let vault = &mut ctx.accounts.vault;

        require!(
            ctx.accounts.approver.key() == vault.authority,
            ErrorCode::Unauthorized
        );

        require!(approver_index < 5, ErrorCode::InvalidApproverIndex);

        require!(
            (request_index as usize) < vault.withdrawal_queue.len(),
            ErrorCode::InvalidRequestIndex
        );

        let request = &mut vault.withdrawal_queue[request_index as usize];

        require!(!request.executed, ErrorCode::AlreadyExecuted);

        // FIX CRIT-002: Check if this approver already approved
        require!(
            !request.approval_bitmap[approver_index as usize],
            ErrorCode::AlreadyApproved
        );

        // Mark this approver as having approved
        request.approval_bitmap[approver_index as usize] = true;

        // Count total approvals
        let approval_count = request.approval_bitmap.iter().filter(|&&x| x).count();

        msg!(
            "✅ Withdrawal approved by approver {} ({}/5 total)",
            approver_index,
            approval_count
        );

        Ok(())
    }

    /// Execute withdrawal (after timelock + approvals)
    pub fn execute_withdrawal(ctx: Context<ExecuteWithdrawal>, request_index: u8) -> Result<()> {
        let vault = &mut ctx.accounts.vault;

        require!(
            (request_index as usize) < vault.withdrawal_queue.len(),
            ErrorCode::InvalidRequestIndex
        );

        let request = &vault.withdrawal_queue[request_index as usize];

        require!(!request.executed, ErrorCode::AlreadyExecuted);

        // FIX CRIT-002: Count approvals from bitmap
        let approval_count = request.approval_bitmap.iter().filter(|&&x| x).count() as u8;

        // Require 3 approvals (3-of-5 multisig)
        require!(approval_count >= 3, ErrorCode::InsufficientApprovals);

        // Require 48-hour timelock
        let current_time = Clock::get()?.unix_timestamp;
        let timelock_duration = 48 * 60 * 60; // 48 hours in seconds
        require!(
            current_time >= request.requested_at + timelock_duration,
            ErrorCode::TimelockNotExpired
        );

        // Extract values before mutable operations
        let amount = request.amount;
        let destination = request.destination;

        // Transfer from vault to destination
        // CRITICAL: We need to drop the vault reference before borrowing account info
        let vault_info = ctx.accounts.vault.to_account_info();
        let dest_info = ctx.accounts.destination.to_account_info();

        let vault_lamports = **vault_info.lamports.borrow();
        **vault_info.try_borrow_mut_lamports()? = vault_lamports
            .checked_sub(amount)
            .ok_or(ErrorCode::Overflow)?;

        let dest_lamports = **dest_info.lamports.borrow();
        **dest_info.try_borrow_mut_lamports()? = dest_lamports
            .checked_add(amount)
            .ok_or(ErrorCode::Overflow)?;

        // Borrow vault again for accounting update
        let vault = &mut ctx.accounts.vault;
        vault.total_withdrawals = vault
            .total_withdrawals
            .checked_add(amount)
            .ok_or(ErrorCode::Overflow)?;

        vault.withdrawal_queue[request_index as usize].executed = true;

        msg!(
            "💸 Withdrawal executed: {} lamports to {}",
            amount,
            destination
        );

        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializeVault<'info> {
    #[account(
        init,
        payer = governance_authority,
        space = 8 + ProtocolFeeVault::INIT_SPACE,
        seeds = [b"protocol_fee_vault"],
        bump
    )]
    pub vault: Account<'info, ProtocolFeeVault>,

    #[account(mut)]
    pub governance_authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CollectFee<'info> {
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump = vault.bump
    )]
    pub vault: Account<'info, ProtocolFeeVault>,

    #[account(mut)]
    pub payer: Signer<'info>,

    // FIX HIGH-001: Add UserAuthority to check emergency pause
    #[account(
        seeds = [b"user_authority", payer.key().as_ref()],
        bump,
        seeds::program = authority_program.key()
    )]
    pub user_authority: Account<'info, authority::UserAuthority>,

    /// CHECK: Authority program for PDA validation
    pub authority_program: AccountInfo<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RequestWithdrawal<'info> {
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump = vault.bump
    )]
    pub vault: Account<'info, ProtocolFeeVault>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct ApproveWithdrawal<'info> {
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump = vault.bump
    )]
    pub vault: Account<'info, ProtocolFeeVault>,

    pub approver: Signer<'info>,
}

#[derive(Accounts)]
pub struct ExecuteWithdrawal<'info> {
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump = vault.bump
    )]
    pub vault: Account<'info, ProtocolFeeVault>,

    /// CHECK: Destination for withdrawal
    #[account(mut)]
    pub destination: UncheckedAccount<'info>,
}

#[account]
#[derive(InitSpace)]
pub struct ProtocolFeeVault {
    pub authority: Pubkey,      // 32 bytes
    pub total_collected: u64,   // 8 bytes
    pub total_withdrawals: u64, // 8 bytes
    #[max_len(10)]
    pub withdrawal_queue: Vec<WithdrawalRequest>, // 4 + (10 * 65) = 654 bytes
    pub bump: u8,               // 1 byte
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct WithdrawalRequest {
    pub amount: u64,                // 8 bytes
    pub destination: Pubkey,        // 32 bytes
    pub requested_at: i64,          // 8 bytes
    pub approval_bitmap: [bool; 5], // FIX CRIT-002: Track which of 5 signers approved (5 bytes)
    pub executed: bool,             // 1 byte
                                    // Total: 54 bytes per request
}

#[error_code]
pub enum ErrorCode {
    #[msg("Unauthorized: Only governance authority can perform this action")]
    Unauthorized,
    #[msg("Insufficient balance in vault")]
    InsufficientBalance,
    #[msg("Invalid withdrawal request index")]
    InvalidRequestIndex,
    #[msg("Withdrawal already executed")]
    AlreadyExecuted,
    #[msg("Insufficient approvals (need 3 of 5)")]
    InsufficientApprovals,
    #[msg("Timelock period has not expired (48 hours required)")]
    TimelockNotExpired,
    #[msg("Arithmetic overflow")]
    Overflow,
    #[msg("This approver has already approved this withdrawal")]
    AlreadyApproved,
    #[msg("Invalid approver index (must be 0-4 for 5-member multisig)")]
    InvalidApproverIndex,
    #[msg("Emergency pause is active - fee collection disabled")]
    EmergencyPaused, // FIX HIGH-001
}
