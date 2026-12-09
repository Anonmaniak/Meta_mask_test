-- ============================================================================
-- Migration 019: memberships are per payment network
-- ============================================================================
-- A paid membership now belongs to the network it was paid on (1 = Ethereum Mainnet,
-- 11155111 = Sepolia testnet). Access counts only memberships paid on the network the admin has
-- selected in /Admin456, so switching from Sepolia to Mainnet asks everyone to pay with real ETH,
-- and switching back brings the Sepolia memberships back (each network keeps its own paid-until).
--
-- Existing rows take the network of the member's latest verified payment for that membership;
-- rows without any such payment (older grandfathered access) take the network selected now.
-- Idempotent: also run at every start-up by platform_db.ensure_platform_tables (before run_migrations
-- applies the numbered files, so 010 is written for this layout).

ALTER TABLE member_subscriptions ADD COLUMN IF NOT EXISTS chain_id INT;

UPDATE member_subscriptions s
SET chain_id = (
    SELECT p.chain_id
    FROM payment_records p
    WHERE p.user_id = s.user_id
      AND p.status = 'verified'
      AND p.chain_id IS NOT NULL
      AND (
            (s.scope_type = 'platform' AND p.purpose = 'platform_entry')
         OR (s.scope_type = 'group' AND p.purpose = 'group_entry' AND p.target_id = s.scope_id)
      )
    ORDER BY p.verified_at DESC NULLS LAST
    LIMIT 1
)
WHERE s.chain_id IS NULL;

UPDATE member_subscriptions
SET chain_id = COALESCE(
    (
        SELECT CASE WHEN (setting_value_json #>> '{}') ~ '^[0-9]+$' THEN (setting_value_json #>> '{}')::int END
        FROM platform_settings
        WHERE setting_key = 'default_balance_chain_id'
    ),
    11155111
)
WHERE chain_id IS NULL;

ALTER TABLE member_subscriptions ALTER COLUMN chain_id SET NOT NULL;

-- Primary key (member, scope, NETWORK). Done once: skipped when the key already has chain_id.
DO $$
DECLARE
    pk_name TEXT;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint c
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
        WHERE c.conrelid = 'member_subscriptions'::regclass AND c.contype = 'p' AND a.attname = 'chain_id'
    ) THEN
        SELECT conname INTO pk_name FROM pg_constraint
        WHERE conrelid = 'member_subscriptions'::regclass AND contype = 'p';
        IF pk_name IS NOT NULL THEN
            EXECUTE format('ALTER TABLE member_subscriptions DROP CONSTRAINT %I', pk_name);
        END IF;
        ALTER TABLE member_subscriptions ADD PRIMARY KEY (user_id, scope_type, scope_id, chain_id);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_member_subs_chain ON member_subscriptions (chain_id, scope_type, scope_id, paid_until);
