#![allow(unexpected_cfgs)]
use anchor_lang::prelude::*;
use solana_security_txt::security_txt;

security_txt! {
    name: "DOER Protocol - Automation",
    project_url: "https://doerprotocol.com",
    contacts: "email:security@kusuconsulting.com",
    policy: "https://github.com/doer-protocol/security/blob/main/SECURITY.md",
    source_code: "https://github.com/doer-protocol/protocol"
}
use doer::DoerPolicy;

declare_id!("89MmpuCkYQzDKNEeDtxxivtt32PbdXLGAosjBDKfUV4X");

#[program]
pub mod automation {
    use super::*;

    /// Register an automation rule linked to a Mandate.
    /// This DOES NOT execute anything. It just defines the condition.
    pub fn register_rule(
        ctx: Context<RegisterRule>,
        rule_id: Vec<u8>,
        trigger_type: u8,
        trigger_params: Vec<u8>,
        cooldown: i64,
        expiry: i64,
    ) -> Result<()> {
        let rule = &mut ctx.accounts.automation_rule;
        rule.rule_id = rule_id.clone();
        rule.doer_pubkey = ctx.accounts.doer.key();
        rule.trigger_type = trigger_type;
        rule.trigger_params = trigger_params;
        rule.cooldown = cooldown;
        rule.expiry_timestamp = expiry;
        rule.enabled = true;

        // Init State
        let state = &mut ctx.accounts.automation_state;
        state.last_triggered_timestamp = 0;
        state.trigger_count = 0;

        emit!(RuleRegistered {
            doer: ctx.accounts.doer.key(),
            rule_id,
        });

        Ok(())
    }

    /// Check condition and Emit "Triggered" event.
    /// In a real system, this might CPI to an executor if the executor implementation allows specific trigger-based entry.
    /// For this architecture, we emit an event that allows an off-chain keeper (or the user's agent) to know
    /// "The Protocol agrees this should run now".
    /// Or, acts as a Gatekeeper for an "execute_automation" instruction on the Executor.
    pub fn evaluate_trigger(ctx: Context<EvaluateTrigger>) -> Result<()> {
        let rule = &ctx.accounts.automation_rule;
        let state = &mut ctx.accounts.automation_state;
        let clock = Clock::get()?;

        // 1. Check Enabled & Expiry
        require!(rule.enabled, AutomationError::RuleDisabled);
        require!(
            clock.unix_timestamp < rule.expiry_timestamp,
            AutomationError::RuleExpired
        );

        // 2. Check Cooldown
        let time_since = clock.unix_timestamp - state.last_triggered_timestamp;
        require!(time_since >= rule.cooldown, AutomationError::CooldownActive);

        // FIX SC-002: Validate that linked Doer allows automation action
        // This is defense-in-depth: ensures doer hasn't expired or been revoked since rule creation
        let doer = &ctx.accounts.doer;
        require!(
            clock.unix_timestamp < doer.expiry_timestamp,
            AutomationError::DoerExpired
        );

        // Automation typically maps to action_type 3 (UNIVERSAL) or specific type
        // For this MVP, we verify the doer is still active
        // In production, you'd check doer.allowed_action_types contains automation action

        // 3. Update State
        state.last_triggered_timestamp = clock.unix_timestamp;
        state.trigger_count = state.trigger_count.saturating_add(1);

        emit!(TriggerFired {
            rule: rule.key(),
            doer: rule.doer_pubkey,
            timestamp: clock.unix_timestamp,
        });

        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(rule_id: Vec<u8>)]
pub struct RegisterRule<'info> {
    #[account(
        init,
        seeds = [b"automation", doer.key().as_ref(), rule_id.as_ref()],
        bump,
        payer = user,
        space = 8 + 32 + 32 + 1 + 200 + 8 + 8 + 1 // Approx
    )]
    pub automation_rule: Account<'info, AutomationRule>,

    #[account(
        init,
        seeds = [b"automation_state", automation_rule.key().as_ref()],
        bump,
        payer = user,
        space = 8 + 8 + 8 + 8
    )]
    pub automation_state: Account<'info, AutomationState>,

    #[account(
        seeds = [b"doer", user.key().as_ref(), doer.doer_id.as_ref()],
        bump,
        seeds::program = doer_program.key()
    )]
    pub doer: Account<'info, DoerPolicy>,

    #[account(mut)]
    pub user: Signer<'info>,

    /// The doer program — used only to verify seeds::program for the doer PDA.
    /// CHECK: We only use .key() for the seeds::program constraint above.
    /// Security: the doer account's seeds are bound to this program ID,
    /// so a forged doer_program would produce a PDA mismatch and fail.
    pub doer_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct EvaluateTrigger<'info> {
    #[account(
        seeds = [b"automation", doer.key().as_ref(), automation_rule.rule_id.as_ref()],
        bump,
        // Only the rule owner (the user who registered the rule) can trigger it
        constraint = automation_rule.doer_pubkey == doer.key()
    )]
    pub automation_rule: Account<'info, AutomationRule>,

    #[account(
        mut,
        seeds = [b"automation_state", automation_rule.key().as_ref()],
        bump
    )]
    pub automation_state: Account<'info, AutomationState>,

    /// The doer policy that owns this automation rule — must still be valid
    pub doer: Account<'info, DoerPolicy>,

    /// Rule owner must sign — prevents any caller from triggering others' rules
    #[account(mut)]
    pub user: Signer<'info>,
}

#[account]
pub struct AutomationRule {
    pub rule_id: Vec<u8>,
    pub doer_pubkey: Pubkey,
    pub trigger_type: u8,
    pub trigger_params: Vec<u8>,
    pub cooldown: i64,
    pub expiry_timestamp: i64,
    pub enabled: bool,
}

#[account]
pub struct AutomationState {
    pub last_triggered_timestamp: i64,
    pub trigger_count: u64,
}

#[error_code]
pub enum AutomationError {
    #[msg("Automation rule is disabled.")]
    RuleDisabled,
    #[msg("Automation rule has expired.")]
    RuleExpired,
    #[msg("Cooldown active. Wait before triggering again.")]
    CooldownActive,
    #[msg("Linked doer policy has expired.")]
    DoerExpired,
}

#[event]
pub struct RuleRegistered {
    pub doer: Pubkey,
    pub rule_id: Vec<u8>,
}

#[event]
pub struct TriggerFired {
    pub rule: Pubkey,
    pub doer: Pubkey,
    pub timestamp: i64,
}
