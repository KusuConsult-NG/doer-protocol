// Fee Classification Logic for DOER Protocol
// This module determines execution fees based on complexity

use anchor_lang::prelude::*;

/// Execution complexity classification
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExecutionClassification {
    Simple = 0,   // $0.50 - Single instruction, single protocol
    Standard = 1, // $0.75 - Most operations
    Complex = 2,  // $1.00 - Multi-protocol or many instructions
}

impl ExecutionClassification {
    /// Returns fee in USD cents
    pub fn fee_usd_cents(&self) -> u64 {
        match self {
            ExecutionClassification::Simple => 50,   // $0.50
            ExecutionClassification::Standard => 75, // $0.75
            ExecutionClassification::Complex => 100, // $1.00
        }
    }
}

/// Classify execution based on complexity metrics
pub fn classify_execution(
    instruction_count: u8,
    protocol_count: u8,
    has_conditionals: bool,
) -> ExecutionClassification {
    // Simple: Single instruction, single protocol, no conditionals
    if instruction_count == 1 && protocol_count == 1 && !has_conditionals {
        return ExecutionClassification::Simple;
    }

    // Complex: 3+ protocols OR 5+ instructions
    if protocol_count >= 3 || instruction_count >= 5 {
        return ExecutionClassification::Complex;
    }

    // Default: Standard
    ExecutionClassification::Standard
}

/// Calculate fee in lamports using Pyth oracle price
///
/// # Arguments
/// * `fee_usd_cents` - Fee in USD cents (5, 10, or 50)
/// * `pyth_price` - SOL/USD price from Pyth oracle (with 8 decimals)
/// * `pyth_exponent` - Price exponent from Pyth (typically -8)
/// * `pyth_confidence` - Price confidence interval
///
/// # Returns
/// Fee in lamports (1 SOL = 1,000,000,000 lamports)
pub fn calculate_fee_lamports(
    fee_usd_cents: u64,
    pyth_price: i64,
    pyth_exponent: i32,
    pyth_confidence: u64,
) -> Result<u64> {
    // Safety checks
    require!(pyth_price > 0, FeeError::InvalidPrice);
    require!(
        (10_000_000..=100_000_000_000).contains(&pyth_price), // $0.10 - $10,000
        FeeError::PriceOutOfBounds
    );

    // Check confidence interval (must be < 5% of price)
    let max_confidence = (pyth_price as u64) / 20; // 5%
    require!(
        pyth_confidence <= max_confidence,
        FeeError::PriceConfidenceTooLow
    );

    // Convert USD cents to full USD with decimals
    // fee_usd_cents = 5 → 0.05 USD → 5_000_000 (with 8 decimals)
    let fee_usd_scaled = (fee_usd_cents as u128)
        .checked_mul(10_u128.pow(6)) // Scale to 8 decimals (cents * 10^6 = 10^8 total)
        .ok_or(FeeError::Overflow)?;

    // Calculate: fee_lamports = (fee_usd / sol_price_usd) * 1e9
    // pyth_price has exponent, so we need to adjust
    let price_scale = 10_i64.pow((-pyth_exponent) as u32);
    let sol_price_usd = pyth_price * price_scale; // Convert to same scale as fee

    let fee_lamports = fee_usd_scaled
        .checked_mul(1_000_000_000) // Lamports per SOL
        .ok_or(FeeError::Overflow)?
        .checked_div(sol_price_usd as u128)
        .ok_or(FeeError::Overflow)?;

    // Bounds check: Min 1000 lamports (~$0.0001), Max 100M lamports (~0.1 SOL)
    let fee_lamports_u64 = u64::try_from(fee_lamports).map_err(|_| FeeError::Overflow)?;
    require!(
        (1_000..=100_000_000).contains(&fee_lamports_u64),
        FeeError::FeeOutOfBounds
    );

    Ok(fee_lamports_u64)
}

/// Simplified fee calculation using fixed SOL price (for testing)
/// Use this when Pyth oracle is not available (e.g., localhost)
pub fn calculate_fee_lamports_fixed(
    fee_usd_cents: u64,
    sol_price_usd: u64, // e.g., 100 for $100/SOL
) -> Result<u64> {
    require!(sol_price_usd > 0, FeeError::InvalidPrice);
    require!(
        (1..=10_000).contains(&sol_price_usd),
        FeeError::PriceOutOfBounds
    );

    // fee_lamports = (fee_usd_cents / 100) / sol_price * 1e9
    // Simplified: fee_lamports = (fee_usd_cents * 1_000_000_000) / (sol_price * 100)
    let fee_usd = fee_usd_cents as u128; // cents
    let fee_lamports = fee_usd
        .checked_mul(1_000_000_000) // * 1e9 lamports
        .ok_or(FeeError::Overflow)?
        .checked_div((sol_price_usd as u128) * 100) // Convert price to cents scale
        .ok_or(FeeError::Overflow)?;

    let fee_lamports_u64 = u64::try_from(fee_lamports).map_err(|_| FeeError::Overflow)?;

    require!(
        (1_000..=100_000_000).contains(&fee_lamports_u64),
        FeeError::FeeOutOfBounds
    );

    Ok(fee_lamports_u64)
}

#[error_code]
pub enum FeeError {
    #[msg("Invalid price from oracle")]
    InvalidPrice,
    #[msg("Price out of bounds ($0.10 - $10,000)")]
    PriceOutOfBounds,
    #[msg("Price confidence too low (>5% deviation)")]
    PriceConfidenceTooLow,
    #[msg("Fee calculation overflow")]
    Overflow,
    #[msg("Calculated fee out of bounds (1k - 100M lamports)")]
    FeeOutOfBounds,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classification() {
        // Simple: 1 instruction, 1 protocol
        assert_eq!(
            classify_execution(1, 1, false),
            ExecutionClassification::Simple
        );

        // Standard: 2 instructions, 2 protocols
        assert_eq!(
            classify_execution(2, 2, false),
            ExecutionClassification::Standard
        );

        // Complex: 5+ instructions
        assert_eq!(
            classify_execution(5, 1, false),
            ExecutionClassification::Complex
        );

        // Complex: 3+ protocols
        assert_eq!(
            classify_execution(2, 3, false),
            ExecutionClassification::Complex
        );
    }

    #[test]
    fn test_fee_calculation_fixed() {
        // $0.10 fee at $100/SOL = 0.001 SOL = 1,000,000 lamports
        let fee = calculate_fee_lamports_fixed(10, 100).unwrap();
        assert_eq!(fee, 1_000_000);

        // $0.05 fee at $100/SOL = 0.0005 SOL = 500,000 lamports
        let fee = calculate_fee_lamports_fixed(5, 100).unwrap();
        assert_eq!(fee, 500_000);

        // $0.50 fee at $100/SOL = 0.005 SOL = 5,000,000 lamports
        let fee = calculate_fee_lamports_fixed(50, 100).unwrap();
        assert_eq!(fee, 5_000_000);
    }
}
