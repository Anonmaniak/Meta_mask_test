-- ============================================================================
-- Migration 018 (DEFERRED, data only): clear the prices of groups that were paid groups
-- ============================================================================
-- NOT applied automatically: run_migrations.py only reads migrations/*.sql, not this folder.
--
-- Groups are free. Since the ETH membership release no code reads is_paid or the entry_fee_* columns,
-- so a group still marked as paid in an older database is ALREADY treated as free. This migration only
-- makes the stored data say the same thing. It changes nothing else: group members, roles, invitations,
-- messages, payment records and subscriptions are not touched (old group payments stay in history).
--
-- 1. Count first (read-only):
--      SELECT COUNT(*) FROM group_access_policies
--      WHERE is_paid = TRUE OR entry_fee_wei <> '0' OR entry_fee_eth <> '0'
--         OR entry_fee_usd <> '0' OR entry_fee_yearly_usd <> '0';
--    0 rows: nothing to do, leave this file where it is.
-- 2. Otherwise: take a Neon snapshot / note the restore point, then move this file to
--    backend/migrations/018_clear_legacy_group_prices.sql and deploy (applied once, recorded in
--    schema_migrations). Running it twice changes nothing.

UPDATE group_access_policies
SET is_paid = FALSE,
    entry_fee_eth = '0',
    entry_fee_wei = '0',
    entry_fee_usd = '0',
    entry_fee_yearly_usd = '0',
    updated_at = CURRENT_TIMESTAMP
WHERE is_paid = TRUE
   OR entry_fee_wei <> '0'
   OR entry_fee_eth <> '0'
   OR entry_fee_usd <> '0'
   OR entry_fee_yearly_usd <> '0';
