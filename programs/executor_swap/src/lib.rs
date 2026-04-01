#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use anchor_lang::solana_program::{
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
};
use solana_security_txt::security_txt;

security_txt! {
    name: "DOER Protocol - Executor Swap",
    project_url: "https://doerprotocol.com",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/doer-protocol/security/blob/main/SECURITY.md",
    source_code: "https://github.com/doer-protocol/protocol"
}

use doer::fee_classification::{calculate_fee_lamports, calculate_fee_lamports_fixed, classify_execution};

use authority::{ExecutorAuthorization, UserAuthority};
use doer::{DoerPolicy, DoerUsage};

/// Devnet/localhost fallback SOL price ($100/SOL) used when the Pyth oracle
/// account is unavailable (default pubkey passed as price_feed on devnet).
const DEVNET_SOL_PRICE_USD: u64 = 100;

/// Parse SOL/USD price from a raw Pyth V2 PriceAccount.
/// See executor_transfer for full doc comment and feed addresses.
fn parse_pyth_price(account: &AccountInfo) -> Option<(i64, i32, u64)> {
    if account.key() == Pubkey::default() {
        return None;
    }
    // Validate Pyth oracle program ownership
    const PYTH_PROGRAM: [u8; 32] = [
        0xd4, 0xf0, 0x77, 0x0e, 0x3a, 0x39, 0x5e, 0x8c,
        0x28, 0x11, 0x6d, 0x01, 0x72, 0x93, 0xf3, 0x07,
        0x8f, 0xac, 0x2f, 0x6b, 0x5f, 0x89, 0xf3, 0x83,
        0x0c, 0x00, 0x79, 0x15, 0x1a, 0x48, 0x14, 0x01,
    ];
    let pyth_pid = Pubkey::new_from_array(PYTH_PROGRAM);
    if *account.owner != pyth_pid && *account.owner != Pubkey::default() {
        msg!("⚠️ price_feed not owned by Pyth program, using fallback");
        return None;
    }
    let data = account.try_borrow_data().ok()?;
    if data.len() < 224 {
        return None;
    }
    let exponent = i32::from_le_bytes(data[20..24].try_into().ok()?);
    let price    = i64::from_le_bytes(data[208..216].try_into().ok()?);
    let conf     = u64::from_le_bytes(data[216..224].try_into().ok()?);
    if price <= 0 { return None; }
    Some((price, exponent, conf))
}

declare_id!("G8oedgkHqGGH2qEDxNbq2QtgJ3Gv8UWTFzKDG8KqSuSB");

#[program]
pub mod executor_swap {
    use super::*;

    /// Execute a Swap via CPI.
    /// CRITICAL: This instruction DOES NOT sign for the user.
    /// The user signs the transaction, but this instruction ensures
    /// that the Doer constraints are respected before logic proceeds.
    ///
    /// For a delegated bot (Custos), the bot signs, and this program
    /// validates the `ExecutorAuthorization` PDA.
    pub fn execute_swap<'a, 'b, 'c, 'info>(
        ctx: Context<'a, 'b, 'c, 'info, ExecuteSwap<'info>>,
        amount_in: u64,
        min_amount_out: u64,
        user_authority_bump: u8,
        _route_data: RouteData, // Jupiter V6 routing data
    ) -> Result<()> {
        // ============================================================================
        // PROTOCOL FEE COLLECTION (ATOMIC - BEFORE SWAP)
        // ============================================================================

        // FIX CRIT-003: Verify vault is initialized before collecting fees
        let vault = &ctx.accounts.protocol_fee_vault;
        let default_pubkey = Pubkey::default();
        require!(
            vault.authority != default_pubkey,
            SwapError::VaultNotInitialized
        );

        // Fee Classification: STANDARD tier (2 instructions, 2 protocols)
        let classification = classify_execution(2, 2, false);
        // Use live Pyth SOL/USD price when available; fall back to $100 on devnet/localhost.
        let fee_usd_cents = classification.fee_usd_cents();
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

        msg!("💰 Collecting protocol fee: {} lamports", fee_lamports);

        let cpi_program = ctx.accounts.protocol_fee_vault_program.to_account_info();
        let cpi_accounts = protocol_fee_vault::cpi::accounts::CollectFee {
            vault: ctx.accounts.protocol_fee_vault.to_account_info(),
            payer: ctx.accounts.user.to_account_info(),
            user_authority: ctx.accounts.user_authority.to_account_info(), // FIX HIGH-001
            authority_program: ctx.accounts.authority_program.to_account_info(), // FIX HIGH-001
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(cpi_program, cpi_accounts);

        protocol_fee_vault::cpi::collect_fee(cpi_ctx, fee_lamports, classification as u8)?;

        // 1. CPI to Doer Program to Validate & Update Usage
        msg!("🛡️ Validating permissions via Doer program...");
        let cpi_program = ctx.accounts.doer_program.to_account_info();
        let cpi_accounts = doer::cpi::accounts::ValidateUsage {
            doer: ctx.accounts.doer.to_account_info(),
            doer_usage: ctx.accounts.doer_usage.to_account_info(),
            executor_authorization: ctx.accounts.executor_authorization.to_account_info(),
            user_authority: ctx.accounts.user_authority.to_account_info(),
            authority_program: ctx.accounts.authority_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(cpi_program, cpi_accounts);

        doer::cpi::validate_and_update_usage(
            cpi_ctx,
            amount_in,
            1, // action_type: SWAP
            ctx.accounts.token_in.key(),
        )?;

        msg!("✅ Permissions validated. Proceeding with swap.");

        // ============================================================================
        // 2. RAW JUPITER CPI INTEGRATION (Bypassing Anchor Version Conflicts)
        // ============================================================================
        msg!("🔄 Executing swap via Jupiter...");

        // Ensure we actually passed remaining accounts for the Jupiter route
        require!(
            !ctx.remaining_accounts.is_empty(),
            SwapError::NoRouteProvided
        );

        // Build AccountMeta list for the target `shared_accounts_route` instruction
        // Based on Jupiter Aggregator v6 IDL
        let mut jupiter_account_metas = vec![
            AccountMeta::new_readonly(ctx.accounts.token_program.key(), false),
            AccountMeta::new(ctx.accounts.user_authority.key(), true), // program_authority (signer)
            AccountMeta::new_readonly(ctx.accounts.user.key(), false), // user_transfer_authority
            AccountMeta::new(ctx.accounts.token_in.key(), false),      // source_token_account
            AccountMeta::new(ctx.accounts.token_out.key(), false),     // destination_token_account
        ];

        // Add dynamically supplied route accounts from the frontend
        let mut jupiter_account_infos = vec![
            ctx.accounts.jupiter_program.to_account_info(),
            ctx.accounts.token_program.to_account_info(),
            ctx.accounts.user_authority.to_account_info(),
            ctx.accounts.user.to_account_info(),
            ctx.accounts.token_in.to_account_info(),
            ctx.accounts.token_out.to_account_info(),
        ];

        for account in ctx.remaining_accounts.iter() {
            jupiter_account_metas.push(match account.is_writable {
                true => AccountMeta::new(account.key(), account.is_signer),
                false => AccountMeta::new_readonly(account.key(), account.is_signer),
            });
            jupiter_account_infos.push(account.clone());
        }

        // Construct the raw instruction payload
        // 1. Discriminator for `shared_accounts_route`
        let mut ix_data = vec![193, 32, 155, 51, 65, 214, 156, 129];
        // 2. Append serialized RouteData
        ix_data.append(&mut _route_data.try_to_vec()?);

        // Create the raw instruction
        let jupiter_ix = Instruction {
            program_id: ctx.accounts.jupiter_program.key(),
            accounts: jupiter_account_metas,
            data: ix_data,
        };

        // Execute CPI with PDA signer (user_authority)
        let user_key = ctx.accounts.user.key();
        let authority_seeds = &[b"authority", user_key.as_ref(), &[user_authority_bump]];
        let signer_seeds = &[&authority_seeds[..]];

        msg!("🚀 Firing raw Jupiter CPI instruction...");

        // FIX HIGH-002 & Token-2022 Support: Secure Slippage validation setup
        // Get initial destination token balance safely across Token and Token-2022
        let initial_balance = {
            let data = ctx.accounts.token_out.try_borrow_data()?;
            require!(data.len() >= 165, SwapError::InvalidTokenAccount);
            let mut amount_bytes = [0u8; 8];
            amount_bytes.copy_from_slice(&data[64..72]);
            u64::from_le_bytes(amount_bytes)
        };

        invoke_signed(&jupiter_ix, &jupiter_account_infos, signer_seeds)?;

        // Validate final destination token balance safely (Token/Token-2022)
        let final_balance = {
            let data = ctx.accounts.token_out.try_borrow_data()?;
            require!(data.len() >= 165, SwapError::InvalidTokenAccount);
            let mut amount_bytes = [0u8; 8];
            amount_bytes.copy_from_slice(&data[64..72]);
            u64::from_le_bytes(amount_bytes)
        };

        let amount_received = final_balance.saturating_sub(initial_balance);

        msg!(
            "✅ Swap Completed. Received: {} (Min Expected: {})",
            amount_received,
            min_amount_out
        );

        require!(
            amount_received >= min_amount_out,
            SwapError::SlippageTooHigh
        );

        emit!(SwapExecuted {
            user: ctx.accounts.user.key(),
            token_in: ctx.accounts.token_in.key(),
            amount_in,
            min_out: min_amount_out,
            executor: ctx.accounts.executor.key(),
        });

        Ok(())
    }
}

// Add Jupiter API models needed for CPI
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct RouteData {
    pub id: u8,
    pub route_plan: Vec<u8>,
    pub in_amount: u64,
    pub quoted_out_amount: u64,
    pub slippage_bps: u16,
    pub platform_fee_bps: u8,
}

// Custom Program ID Wrapper to avoid naming collision with Doer struct
#[derive(Clone)]
pub struct DoerProgram;
impl Id for DoerProgram {
    fn id() -> Pubkey {
        doer::ID
    }
}

#[derive(Accounts)]
pub struct ExecuteSwap<'info> {
    #[account(mut)]
    pub user: Signer<'info>, // Or the Executor if delegated

    /// CHECK: The executor signing this transaction (can be same as user)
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

    /// Token account for input token (e.g., SOL/USDC)
    /// CHECK: Validated in Jupiter CPI
    #[account(mut)]
    pub token_in: AccountInfo<'info>,

    /// Token account for output token
    /// CHECK: Validated in Jupiter CPI
    #[account(mut)]
    pub token_out: AccountInfo<'info>,

    // PROTOCOL FEE VAULT ACCOUNTS
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump,
        seeds::program = protocol_fee_vault_program.key()
    )]
    pub protocol_fee_vault: Account<'info, protocol_fee_vault::ProtocolFeeVault>,

    /// CHECK: Jupiter Aggregator v6 Program ID
    pub jupiter_program: AccountInfo<'info>,

    /// CHECK: Pyth V2 SOL/USD price feed. Pass live feed for mainnet pricing or
    /// Pubkey::default() for the $100 devnet fallback.
    pub price_feed: AccountInfo<'info>,

    pub authority_program: Program<'info, AuthorityProgram>,
    pub doer_program: Program<'info, DoerProgram>,
    pub protocol_fee_vault_program: Program<'info, ProtocolFeeVaultProgram>,
    pub token_program: Program<'info, anchor_spl::token::Token>,
    pub system_program: Program<'info, System>,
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

#[event]
pub struct SwapExecuted {
    pub user: Pubkey,
    pub token_in: Pubkey,
    pub amount_in: u64,
    pub min_out: u64,
    pub executor: Pubkey,
}

/// FIX CRIT-003: Error codes for swap execution
#[error_code]
pub enum SwapError {
    #[msg("Protocol fee vault is not initialized - cannot collect fees")]
    VaultNotInitialized,
    #[msg("Jupiter Swap Exceeded Max Slippage")]
    SlippageTooHigh,
    #[msg("No routing accounts provided for Jupiter CPI")]
    NoRouteProvided,
    #[msg("Invalid Token Account structure provided for output token")]
    InvalidTokenAccount,
}
