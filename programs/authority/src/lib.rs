#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;

#[cfg(not(feature = "no-entrypoint"))]
use solana_security_txt::security_txt;

#[cfg(not(feature = "no-entrypoint"))]
security_txt! {
    name: "DOER Protocol - Authority Program",
    project_url: "https://github.com/kusuconsulting/doer",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/kusuconsulting/doer/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/kusuconsulting/doer",
    auditors: "Internal Security Team"
}

declare_id!("DvZtr1Ggu61tKa7115Y2vxuTCjdxPvyP7tENTmMYcz5E");

#[program]
pub mod authority {
    use super::*;

    /// Initialize the UserAuthority account.
    /// This is the Root of Trust for a user.
    pub fn initialize_authority(ctx: Context<InitializeAuthority>) -> Result<()> {
        let user_authority = &mut ctx.accounts.user_authority;
        let clock = Clock::get()?;

        user_authority.user_pubkey = ctx.accounts.user.key();
        user_authority.authority_version = 1;
        user_authority.emergency_pause = false;

        // Default global limits (can be updated later)
        user_authority.global_spend_limit = u64::MAX;

        // FIX CRIT-001: Initialize session with 24-hour expiry
        user_authority.session_expiry_timestamp = clock.unix_timestamp + (24 * 60 * 60);

        emit!(AuthorityInitialized {
            user: ctx.accounts.user.key(),
        });
        Ok(())
    }

    /// Authorize a new executor (e.g. Bot or Custos).
    /// Creates a scoped PDA that allows this key to act on the user's behalf.
    pub fn authorize_executor(
        ctx: Context<AuthorizeExecutor>,
        scope_hash: [u8; 32],
        expiry: i64,
        max_spend: u64,
    ) -> Result<()> {
        let executor_authorization = &mut ctx.accounts.executor_authorization;
        executor_authorization.user_pubkey = ctx.accounts.user.key();
        executor_authorization.executor_pubkey = ctx.accounts.executor.key();
        executor_authorization.scope_hash = scope_hash;
        executor_authorization.expiry_timestamp = expiry;
        executor_authorization.max_spend = max_spend;
        executor_authorization.revoked = false;
        executor_authorization.authority_bump = ctx.bumps.executor_authorization;

        emit!(ExecutorAuthorized {
            user: ctx.accounts.user.key(),
            executor: ctx.accounts.executor.key(),
            scope_hash,
            expiry,
        });

        Ok(())
    }

    /// Revoke an executor instantly.
    pub fn revoke_executor(ctx: Context<RevokeExecutor>) -> Result<()> {
        let executor_authorization = &mut ctx.accounts.executor_authorization;
        executor_authorization.revoked = true;

        emit!(ExecutorRevoked {
            user: ctx.accounts.user.key(),
            executor: executor_authorization.executor_pubkey,
        });

        Ok(())
    }

    /// FIX CRIT-001: Update session expiry (extend session)
    /// User calls this after biometric re-authentication on frontend
    pub fn update_session(ctx: Context<UpdateSession>, duration_seconds: i64) -> Result<()> {
        let user_authority = &mut ctx.accounts.user_authority;
        let clock = Clock::get()?;

        // Limit max session duration to 7 days
        let max_duration = 7 * 24 * 60 * 60;
        let safe_duration = if duration_seconds > max_duration {
            max_duration
        } else {
            duration_seconds
        };

        user_authority.session_expiry_timestamp = clock.unix_timestamp + safe_duration;

        emit!(SessionUpdated {
            user: ctx.accounts.user.key(),
            new_expiry: user_authority.session_expiry_timestamp,
        });

        Ok(())
    }
}

// -----------------------------------------------------------------------------
// CONTEXTS
// -----------------------------------------------------------------------------

#[derive(Accounts)]
pub struct InitializeAuthority<'info> {
    #[account(
        init,
        seeds = [b"authority", user.key().as_ref()],
        bump,
        payer = user,
        space = 8 + 32 + 8 + 8 + 1 + 1 // Discrete space allocation
    )]
    pub user_authority: Account<'info, UserAuthority>,

    #[account(mut)]
    pub user: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AuthorizeExecutor<'info> {
    #[account(
        mut,
        seeds = [b"authority", user.key().as_ref()],
        bump,
        constraint = user_authority.user_pubkey == user.key()
    )]
    pub user_authority: Account<'info, UserAuthority>,

    #[account(
        init,
        seeds = [b"executor", user.key().as_ref(), executor.key().as_ref()],
        bump,
        payer = user,
        space = 8 + 32 + 32 + 32 + 8 + 8 + 1 + 1 // Discrete space allocation
    )]
    pub executor_authorization: Account<'info, ExecutorAuthorization>,

    /// The key being authorized (does not need to sign here)
    ///CHECK: Just storing the pubkey
    pub executor: UncheckedAccount<'info>,

    #[account(mut)]
    pub user: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevokeExecutor<'info> {
    #[account(
        mut,
        seeds = [b"executor", user.key().as_ref(), executor_authorization.executor_pubkey.as_ref()],
        bump,
        constraint = executor_authorization.user_pubkey == user.key()
    )]
    pub executor_authorization: Account<'info, ExecutorAuthorization>,

    #[account(mut)]
    pub user: Signer<'info>,
}

/// FIX CRIT-001: Context for updating session expiry
#[derive(Accounts)]
pub struct UpdateSession<'info> {
    #[account(
        mut,
        seeds = [b"authority", user.key().as_ref()],
        bump,
        constraint = user_authority.user_pubkey == user.key()
    )]
    pub user_authority: Account<'info, UserAuthority>,

    #[account(mut)]
    pub user: Signer<'info>,
}

// -----------------------------------------------------------------------------
// STATE
// -----------------------------------------------------------------------------

#[account]
pub struct UserAuthority {
    pub user_pubkey: Pubkey,
    pub global_spend_limit: u64,
    pub session_expiry_timestamp: i64,
    pub emergency_pause: bool,
    pub authority_version: u8,
}

#[account]
pub struct ExecutorAuthorization {
    pub user_pubkey: Pubkey,
    pub executor_pubkey: Pubkey,
    pub scope_hash: [u8; 32], // Hash of allowed actions/contracts
    pub max_spend: u64,
    pub expiry_timestamp: i64,
    pub revoked: bool,
    pub authority_bump: u8,
}

// -----------------------------------------------------------------------------
// EVENTS
// -----------------------------------------------------------------------------

#[event]
pub struct AuthorityInitialized {
    pub user: Pubkey,
}

#[event]
pub struct ExecutorAuthorized {
    pub user: Pubkey,
    pub executor: Pubkey,
    pub scope_hash: [u8; 32],
    pub expiry: i64,
}

#[event]
pub struct ExecutorRevoked {
    pub user: Pubkey,
    pub executor: Pubkey,
}

/// FIX CRIT-001: Event for session updates
#[event]
pub struct SessionUpdated {
    pub user: Pubkey,
    pub new_expiry: i64,
}
