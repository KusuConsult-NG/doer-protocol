#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use solana_security_txt::security_txt;

security_txt! {
    name: "DOER Protocol - Executor NFT",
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

declare_id!("7mx72xSPwhubsp8bLMPxMye9dCAPuuV14jq7rTg2JRRy");

#[program]
pub mod executor_nft {
    use super::*;

    /// Execute an NFT buy/sweep via Tensor CPI.
    /// CRITICAL: This instruction DOES NOT sign for the user.
    /// The user signs the transaction, but this instruction ensures
    /// that the Doer constraints are respected before logic proceeds.
    pub fn execute_nft_buy(
        ctx: Context<ExecuteNftBuy>,
        max_price_lamports: u64,
        _nft_mint: Pubkey, // Specific NFT to buy or Collection ID
    ) -> Result<()> {
        // ============================================================================
        // PROTOCOL FEE COLLECTION (ATOMIC - BEFORE SWEEP)
        // ============================================================================

        // FIX CRIT-003: Verify vault is initialized before collecting fees
        let vault = &ctx.accounts.protocol_fee_vault;
        let default_pubkey = Pubkey::default();
        require!(
            vault.authority != default_pubkey,
            NftError::VaultNotInitialized
        );

        // Fee Classification: SIMPLE tier (NFT sweeps are single-step CPI)
        let classification = classify_execution(1, 1, false);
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

        msg!("💰 Collecting NFT sweep platform fee: {} lamports", fee_lamports);

        let cpi_program = ctx.accounts.protocol_fee_vault_program.to_account_info();
        let cpi_accounts = protocol_fee_vault::cpi::accounts::CollectFee {
            vault: ctx.accounts.protocol_fee_vault.to_account_info(),
            payer: ctx.accounts.user.to_account_info(),
            user_authority: ctx.accounts.user_authority.to_account_info(),
            authority_program: ctx.accounts.authority_program.to_account_info(),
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
            max_price_lamports,
            1, // action_type: SWAP/BUY
            _nft_mint,
        )?;

        // ── Tensor NFT CPI ────────────────────────────────────────────────────────
        // Feature flags:
        //   devnet-sim  (default): logs the authorisation and emits the event.
        //                         No actual NFT transfer; safe for devnet testing.
        //   <none/mainnet>:       fires a raw CPI to TSwap (TSWAPaqyCSx2KABk68Shruf)
        //                         using the canonical `buy_nft` discriminator.

        #[cfg(feature = "devnet-sim")]
        {
            msg!(
                "⚠️ [devnet-sim] Tensor CPI skipped. Max authorised: {} lamports",
                max_price_lamports
            );
        }

        #[cfg(not(feature = "devnet-sim"))]
        {
            use anchor_lang::solana_program::{
                instruction::{AccountMeta, Instruction},
                program::invoke,
            };

            // TSwap `buy_nft` discriminator (Tensor Swap IDL v2.x).
            // Update if Tensor releases a breaking IDL version — check
            // https://github.com/tensor-foundation/idls for the latest.
            let discriminator: [u8; 8] = [102, 6, 61, 18, 1, 218, 235, 234];
            let mut ix_data = discriminator.to_vec();
            // Append max_price_lamports as u64 LE (the price cap argument).
            ix_data.extend_from_slice(&max_price_lamports.to_le_bytes());

            // All Tensor accounts are supplied by the frontend in remaining_accounts.
            // TSwap buy_nft requires at minimum 8 accounts (pool, nft_mint,
            // nft_token, buyer, seller, etc.).
            require!(
                ctx.remaining_accounts.len() >= 8,
                NftError::NoTensorAccounts
            );

            let mut account_metas: Vec<AccountMeta> = Vec::new();
            let mut account_infos: Vec<AccountInfo> = Vec::new();
            account_infos.push(ctx.accounts.tensor_program.to_account_info());

            for acc in ctx.remaining_accounts.iter() {
                account_metas.push(if acc.is_writable {
                    AccountMeta::new(acc.key(), acc.is_signer)
                } else {
                    AccountMeta::new_readonly(acc.key(), acc.is_signer)
                });
                account_infos.push(acc.clone());
            }

            let tensor_ix = Instruction {
                program_id: ctx.accounts.tensor_program.key(),
                accounts: account_metas,
                data: ix_data,
            };

            // `invoke()` is correct here: the user is a Signer<> on the outer
            // transaction. No PDA signing needed for the TSwap buy path.
            invoke(&tensor_ix, &account_infos)?;

            msg!("✅ Tensor buy_nft CPI executed. Max price: {} lamports", max_price_lamports);
        }

        emit!(NftSweepExecuted {
            user: ctx.accounts.user.key(),
            nft_mint: _nft_mint,
            max_price: max_price_lamports,
            executor: ctx.accounts.executor.key(),
        });

        Ok(())
    }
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
pub struct ExecuteNftBuy<'info> {
    #[account(mut)]
    pub user: Signer<'info>, // Or the Executor if delegated

    /// CHECK: The executor signing this transaction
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

    // PROTOCOL FEE VAULT ACCOUNTS
    #[account(
        mut,
        seeds = [b"protocol_fee_vault"],
        bump,
        seeds::program = protocol_fee_vault_program.key()
    )]
    pub protocol_fee_vault: Account<'info, protocol_fee_vault::ProtocolFeeVault>,

    /// CHECK: Pyth V2 SOL/USD price feed. Pass live feed for mainnet pricing or
    /// Pubkey::default() for the $100 devnet fallback.
    pub price_feed: AccountInfo<'info>,

    /// CHECK: Tensor Marketplace Program ID (TSWAPaqyCSx2KABk68Shruf4rp7CxcAi9RNM9USjGQN).
    pub tensor_program: AccountInfo<'info>,

    pub authority_program: Program<'info, AuthorityProgram>,
    pub doer_program: Program<'info, DoerProgram>,
    pub protocol_fee_vault_program: Program<'info, ProtocolFeeVaultProgram>,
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
pub struct NftSweepExecuted {
    pub user: Pubkey,
    pub nft_mint: Pubkey,
    pub max_price: u64,
    pub executor: Pubkey,
}

#[error_code]
pub enum NftError {
    #[msg("Protocol fee vault is not initialized - cannot collect fees")]
    VaultNotInitialized,
    #[msg("Tensor Sweep Exceeded Max Authorized Execution Price")]
    SlippageTooHigh,
    #[msg("Tensor accounts must be supplied in remaining_accounts")]
    NoTensorAccounts,
}
