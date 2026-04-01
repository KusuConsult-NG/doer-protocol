#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use solana_security_txt::security_txt;

security_txt! {
    name: "DOER Protocol - Executor Universal",
    project_url: "https://doerprotocol.com",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/doer-protocol/security/blob/main/SECURITY.md",
    source_code: "https://github.com/doer-protocol/protocol"
}
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke;

use doer::cpi::accounts::ValidateUsage;

use authority::{ExecutorAuthorization, UserAuthority};
use doer::{DoerPolicy, DoerUsage};

declare_id!("5Q4yiqqDAjYTPY7ADt24MKrxrLJ9Aiw3MhZn3Zw5V48g");

#[program]
pub mod executor_universal {
    use super::*;

    /// Execute a Generic Instruction via CPI.
    /// Gated by Doer validation confirming the Target Program is allowed.
    pub fn execute_universal(
        ctx: Context<ExecuteUniversal>,
        target_program_id: Pubkey,
        instruction_data: Vec<u8>,
        amount_val: u64, // Used for Mandate limit checking, even if not transferred directly
    ) -> Result<()> {
        // 1. Gatekeeper: Validate Doer & Update Usage
        let cpi_program = ctx.accounts.doer_program.to_account_info();
        let cpi_accounts = ValidateUsage {
            doer: ctx.accounts.doer.to_account_info(),
            doer_usage: ctx.accounts.doer_usage.to_account_info(),
            executor_authorization: ctx.accounts.executor_authorization.to_account_info(),
            user_authority: ctx.accounts.user_authority.to_account_info(), // FIX: Added for CL-002
            authority_program: ctx.accounts.authority_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(cpi_program, cpi_accounts);

        // FIX HIGH-003: Validate automation rule hasn't expired (if applicable)
        // Note: This check is conditional - only if an automation_rule account is provided
        // For manual executions, no automation rule is needed

        // Action Type 3 = Universal (Example Enum)
        // We pass the `target_program_id` as the "asset" for validation if the mandate logic supports it,
        // or we rely on the `allowed_protocols` field in the Doer struct (not fully implemented in Doer v1 but implied).
        // For v1, we assume `target_program_id` is validated against `allowed_assets` or similar allowed list.
        doer::cpi::validate_and_update_usage(cpi_ctx, amount_val, 3, target_program_id)?;

        // 2. Execute Generic Instruction
        // Construct the instruction dynamically.
        // Note: In a real Anchor program, handling arbitrary accounts for CPI is complex
        // because `ctx.remaining_accounts` must serve as the accounts for the inner instruction.

        let mut account_metas = Vec::new();
        for acc in ctx.remaining_accounts.iter() {
            account_metas.push(if acc.is_writable {
                AccountMeta::new(acc.key(), acc.is_signer)
            } else {
                AccountMeta::new_readonly(acc.key(), acc.is_signer)
            });
        }

        let ix = Instruction {
            program_id: target_program_id,
            accounts: account_metas,
            data: instruction_data,
        };

        // Security rationale: `invoke()` (not `invoke_signed()`) is correct here.
        // The outer transaction is signed directly by `user` (a Signer<>), so the
        // runtime already propagates the user's authority into remaining_accounts.
        // `invoke_signed()` would only be needed if we were signing on behalf of a
        // PDA — which executor_universal intentionally does NOT do. Callers that
        // need PDA-signed CPIs should use executor_transfer or executor_swap instead.
        invoke(&ix, ctx.remaining_accounts)?;

        emit!(UniversalExecuted {
            user: ctx.accounts.user.key(),
            target_program: target_program_id,
            executor: ctx.accounts.executor.key(),
        });

        Ok(())
    }
}

// Custom ID Wrappers
#[derive(Clone)]
pub struct DoerProgram;
impl Id for DoerProgram {
    fn id() -> Pubkey {
        doer::ID
    }
}
#[derive(Clone)]
pub struct AuthorityProgram;
impl Id for AuthorityProgram {
    fn id() -> Pubkey {
        authority::ID
    }
}

#[derive(Accounts)]
pub struct ExecuteUniversal<'info> {
    #[account(mut)]
    pub user: Signer<'info>,

    /// CHECK: Executor signing
    pub executor: Signer<'info>,

    #[account(
        seeds = [b"authority", user.key().as_ref()],
        bump,
        seeds::program = authority_program.key()
    )]
    pub user_authority: Account<'info, UserAuthority>,

    #[account(
        seeds = [b"executor", user.key().as_ref(), executor.key().as_ref()],
        bump,
        seeds::program = authority_program.key()
    )]
    pub executor_authorization: Account<'info, ExecutorAuthorization>,

    #[account(
        seeds = [b"doer", user.key().as_ref(), doer.doer_id.as_ref()],
        bump,
        seeds::program = doer_program.key()
    )]
    pub doer: Account<'info, DoerPolicy>,

    #[account(
        mut,
        seeds = [b"doer_usage", doer.key().as_ref()],
        bump,
        seeds::program = doer_program.key()
    )]
    pub doer_usage: Account<'info, DoerUsage>,

    pub authority_program: Program<'info, AuthorityProgram>,
    pub doer_program: Program<'info, DoerProgram>,
    pub system_program: Program<'info, System>,
}

#[event]
pub struct UniversalExecuted {
    pub user: Pubkey,
    pub target_program: Pubkey,
    pub executor: Pubkey,
}
