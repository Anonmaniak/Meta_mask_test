-- ============================================================================
-- Migration 004: Dual Qualification Requirements for Level Definitions
-- Adds independent minimum verified payment requirement (min_payment_wei)
--
-- Levels were removed. IF EXISTS keeps this a no-op on databases that never had the table
-- (new installs) or no longer have it (after migrations/deferred/017_drop_legacy_levels.sql).
-- ============================================================================

ALTER TABLE IF EXISTS level_definitions
ADD COLUMN IF NOT EXISTS min_payment_wei VARCHAR(78) NOT NULL DEFAULT '0';
