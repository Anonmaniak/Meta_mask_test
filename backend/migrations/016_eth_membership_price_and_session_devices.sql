-- ============================================================================
-- Migration 016: one ETH membership price, and logins tied to devices
-- ============================================================================
-- Applied ONCE by run_migrations.py (it is deliberately not re-run at every start-up).

-- 1. Which device a login registered. Signing that device out ends the login, so a signed-out browser
--    cannot quietly register a new device with its old login.
ALTER TABLE chat_auth_sessions ADD COLUMN IF NOT EXISTS device_id VARCHAR(64);
CREATE INDEX IF NOT EXISTS idx_sessions_device ON chat_auth_sessions(device_id) WHERE device_id IS NOT NULL;

-- 2. The membership price is now ONE admin-set monthly amount in ETH (setting
--    'membership_monthly_fee_eth'; a year costs 12 x). The old USD price cannot be converted without
--    inventing an exchange rate, so:
--      - membership that was FREE (no USD price, or a USD price of 0) stays free: the ETH price is set to "0";
--      - membership that had a USD price gets NO ETH price: new payments stay closed (fail closed, nobody
--        gets in free) until the admin enters the ETH price. Existing paid members keep their access.
INSERT INTO platform_settings (setting_key, setting_value_json, updated_by, updated_at)
SELECT 'membership_monthly_fee_eth', '"0"'::jsonb, 'migration_016', CURRENT_TIMESTAMP
WHERE NOT EXISTS (SELECT 1 FROM platform_settings WHERE setting_key = 'membership_monthly_fee_eth')
  AND (
        NOT EXISTS (SELECT 1 FROM platform_settings WHERE setting_key = 'platform_entry_fee_usd')
     OR EXISTS (
            SELECT 1 FROM platform_settings
            WHERE setting_key = 'platform_entry_fee_usd'
              AND (CASE WHEN (setting_value_json #>> '{}') ~ '^[0-9]+(\.[0-9]+)?$'
                        THEN (setting_value_json #>> '{}')::numeric END) = 0
        )
  );
