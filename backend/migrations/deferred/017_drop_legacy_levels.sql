-- ============================================================================
-- Migration 017 (DEFERRED): drop the removed level / wallet-balance schema
-- ============================================================================
-- NOT applied automatically: run_migrations.py only reads migrations/*.sql, not this folder.
--
-- Apply it in a LATER release, once the release that stopped using these columns is stable and you no
-- longer need to roll the app back to an older build (older builds read these columns):
--   1. take a Neon snapshot / note the restore point;
--   2. move this file to backend/migrations/017_drop_legacy_levels.sql and deploy;
--      the build step (python run_migrations.py) applies it once and records it in schema_migrations.
--
-- Nothing in the current code reads or writes any of these objects. Payment records, subscriptions,
-- accounts and wallet links are NOT touched.

ALTER TABLE chat_users
    DROP COLUMN IF EXISTS current_level,
    DROP COLUMN IF EXISTS highest_level,
    DROP COLUMN IF EXISTS qualifying_balance_wei,
    DROP COLUMN IF EXISTS qualifying_chain_id,
    DROP COLUMN IF EXISTS last_balance_verified_at,
    DROP COLUMN IF EXISTS level_grace_expires_at;

ALTER TABLE public_chat_messages DROP COLUMN IF EXISTS author_level;

ALTER TABLE group_access_policies
    DROP COLUMN IF EXISTS min_level,
    DROP COLUMN IF EXISTS min_eth_balance_wei;

DROP TABLE IF EXISTS level_history;
DROP TABLE IF EXISTS wallet_balance_snapshots;
DROP TABLE IF EXISTS level_definitions;

-- The old USD pricing settings (replaced by 'membership_monthly_fee_eth').
DELETE FROM platform_settings
WHERE setting_key IN ('platform_entry_fee_usd', 'platform_yearly_fee_usd', 'use_live_eth_price',
                      'eth_usd_price', 'platform_entry_fee_eth');
