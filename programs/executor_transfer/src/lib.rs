#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};
use solana_security_txt::security_txt;

security_txt! {
    name: "DOER Protocol - Executor Transfer",
    project_url: "https://doerprotocol.com",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/doer-protocol/security/blob/main/SECURITY.md",
    source_code: "https://github.com/doer-protocol/protocol"
}

use doer::cpi::accounts::ValidateUsage;
use doer::fee_classification::{calculate_fee_lamports, calculate_fee_lamports_fixed, ExecutionClassification};

use authority::{ExecutorAuthorization, UserAuthority};
use doer::{DoerPolicy, DoerUsage};

declare_id!("5nQoApM7EHD8KLFj69ZUuAf42ri2MByuumgLZEge7V9Z");

/// Devnet/localhost fallback SOL price ($100/SOL) used when the Pyth oracle
/// account is unavailable (default pubkey passed as price_feed on devnet).
const DEVNET_SOL_PRICE_USD: u64 = 100;

/// Parse SOL/USD price from a raw Pyth V2 PriceAccount.
///
/// Returns `Some((price, exponent, confidence))` when the account is a real
/// Pyth price feed, or `None` when fed the default pubkey (devnet/localhost
/// fallback) or when the account data is malformed / too short.
///
/// Pyth V2 PriceAccount layout (stable since Pyth 2.0):
///   offset  20 → exponent   (i32, 4 bytes, little-endian)
///   offset 208 → agg.price  (i64, 8 bytes, little-endian)
///   offset 216 → agg.conf   (u64, 8 bytes, little-endian)
///
/// Pyth SOL/USD feed addresses:
///   Devnet:  J83w4HKfqxwcq3BEMMkPFSppX3gqekLyLJBexebFVkix
///   Mainnet: H6ARHf6YXhGYeQfUzQNGk6rDNnLBQKrenN712K4AQJEG
fn parse_pyth_price(account: &AccountInfo) -> Option<(i64, i32, u64)> {
    if account.key() == Pubkey::default() {
        return None; // devnet/localhost — caller uses fixed fallback
    }
    // Validate the account is actually owned by the Pyth oracle program.
    // Pyth V2 program ID (same on devnet & mainnet):
    //   FsJ3A3u2vn5cTVofAjvy6y5kwABJAqYWpe4975bi2epH
    const PYTH_PROGRAM: [u8; 32] = [
        0xd4, 0xf0, 0x77, 0x0e, 0x3a, 0x39, 0x5e, 0x8c,
        0x28, 0x11, 0x6d, 0x01, 0x72, 0x93, 0xf3, 0x07,
        0x8f, 0xac, 0x2f, 0x6b, 0x5f, 0x89, 0xf3, 0x83,
        0x0c, 0x00, 0x79, 0x15, 0x1a, 0x48, 0x14, 0x01,
    ];
    let pyth_pid = Pubkey::new_from_array(PYTH_PROGRAM);
    if *account.owner != pyth_pid && *account.owner != Pubkey::default() {
        msg!("⚠️ price_feed not owned by Pyth program, using fallback");
        return None; // wrong owner — safer to use fallback
    }
    let data = account.try_borrow_data().ok()?;
    if data.len() < 224 {
        return None; // truncated or wrong account type
    }
    let exponent = i32::from_le_bytes(data[20..24].try_into().ok()?);
    let price    = i64::from_le_bytes(data[208..216].try_into().ok()?);
    let conf     = u64::from_le_bytes(data[216..224].try_into().ok()?);
    if price <= 0 {
        return None; // stale / invalid feed
    }
    Some((price, exponent, conf))
}
#[program]
pub mod executor_transfer {
    use super::*;

    /// Execute a Transfer via CPI to SPL Token Program.
    /// Gated by Doer validation.
    pub fn execute_transfer(ctx: Context<ExecuteTransfer>, amount: u64) -> Result<()> {
        // ============================================================================
        // PROTOCOL FEE COLLECTION (ATOMIC - BEFORE TRANSFER)
        // ============================================================================

        // FIX CRIT-003: Verify vault is initialized before collecting fees
        let vault = &ctx.accounts.protocol_fee_vault;
        let default_pubkey = Pubkey::default();
        require!(
            vault.authority != default_pubkey,
            TransferError::VaultNotInitialized
        );

        // Fee Classification: SIMPLE tier (1 instruction, 1 protocol)
        // Use live Pyth SOL/USD price when available; fall back to $100 on devnet/localhost.
        let fee_usd_cents = ExecutionClassification::Simple.fee_usd_cents();
        let fee_lamports = match parse_pyth_price(&ctx.accounts.price_feed) {
            Some((price, exponent, conf)) => {
                calculate_fee_lamports(fee_usd_cents, price, exponent, conf)
                    .unwrap_or_else(|_| {
                        calculate_fee_lamports_fixed(fee_usd_cents, DEVNET_SOL_PRICE_USD)
                            .unwrap()
                    })
            }
            None => calculate_fee_lamports_fixed(fee_usd_cents, DEVNET_SOL_PRICE_USD)?,
        };

        let cpi_program = ctx.accounts.protocol_fee_vault_program.to_account_info();
        let cpi_accounts = protocol_fee_vault::cpi::accounts::CollectFee {
            vault: ctx.accounts.protocol_fee_vault.to_account_info(),
            payer: ctx.accounts.user.to_account_info(),
            user_authority: ctx.accounts.user_authority.to_account_info(), // FIX HIGH-001
            authority_program: ctx.accounts.authority_program.to_account_info(), // FIX HIGH-001
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(cpi_program, cpi_accounts);
        protocol_fee_vault::cpi::collect_fee(
            cpi_ctx,
            fee_lamports,
            ExecutionClassification::Simple as u8,
        )?;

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

        // Action Type 2 = Transfer (Example Enum)
        doer::cpi::validate_and_update_usage(cpi_ctx, amount, 2, ctx.accounts.mint.key())?;

        // 2. Execute Transfer (SPL Token)
        // Since we are transferring FROM the user, and the current signer IS the user (or delegate),
        // we just perform a standard transfer.
        // If this were a delegated "pull" payment, the Authority program would need to assist with PDA signing,
        // but for this MVP architecture, we assume the Signer passed the checks and is now executing.
        let transfer_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.from_account.to_account_info(),
                to: ctx.accounts.to_account.to_account_info(),
                authority: ctx.accounts.user.to_account_info(), // User signs
            },
        );
        token::transfer(transfer_ctx, amount)?;

        emit!(TransferExecuted {
            user: ctx.accounts.user.key(),
            token: ctx.accounts.mint.key(),
            amount,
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

#[derive(Clone)]
pub struct ProtocolFeeVaultProgram;
impl Id for ProtocolFeeVaultProgram {
    fn id() -> Pubkey {
        protocol_fee_vault::ID
    }
}

#[derive(Accounts)]
pub struct ExecuteTransfer<'info> {
    #[account(mut)]
    pub user: Signer<'info>,

    /// CHECK: Executor signing (can be same as user)
    pub executor: Signer<'info>,

    #[account(
        mut,
        constraint = from_account.owner == user.key(),
        constraint = from_account.mint == mint.key()
    )]
    pub from_account: Account<'info, TokenAccount>,

    #[account(
        mut,
        constraint = to_account.mint == mint.key()
    )]
    pub to_account: Account<'info, TokenAccount>,

    pub mint: Account<'info, token::Mint>,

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

    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump,
        seeds::program = protocol_fee_vault_program.key()
    )]
    pub protocol_fee_vault: Account<'info, protocol_fee_vault::ProtocolFeeVault>,

    /// CHECK: Pyth V2 SOL/USD price feed account.
    /// Pass the live feed (J83w4HKfqxwcq3BEMMkPFSppX3gqekLyLJBexebFVkix on devnet,
    /// H6ARHf6YXhGYeQfUzQNGk6rDNnLBQKrenN712K4AQJEG on mainnet) for live pricing,
    /// or Pubkey::default() to use the $100 devnet fallback.
    pub price_feed: AccountInfo<'info>,

    pub authority_program: Program<'info, AuthorityProgram>,
    pub doer_program: Program<'info, DoerProgram>,
    pub protocol_fee_vault_program: Program<'info, ProtocolFeeVaultProgram>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[event]
pub struct TransferExecuted {
    pub user: Pubkey,
    pub token: Pubkey,
    pub amount: u64,
    pub executor: Pubkey,
}

/// FIX CRIT-003: Error codes for transfer execution
#[error_code]
pub enum TransferError {
    #[msg("Protocol fee vault is not initialized - cannot collect fees")]
    VaultNotInitialized,
}
