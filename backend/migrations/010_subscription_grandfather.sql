-- ============================================================================
-- Migration 010 (runs ONCE, tracked by schema_migrations): grandfather existing payers
-- ============================================================================
-- Before subscriptions, a payment bought permanent access. So nobody is locked out the moment this ships,
-- everyone who already paid (or is already inside a paid group) gets 30 days to renew.
--
-- Memberships are per payment network (migration 019, which platform_db.ensure_platform_tables applies
-- at start-up before this file runs): these rows go to the network selected now, and ON CONFLICT has no
-- column list so it matches the (member, scope, network) key.
INSERT INTO member_subscriptions (user_id, scope_type, scope_id, chain_id, paid_until, last_period)
SELECT DISTINCT u.user_id, 'platform', 'platform',
       COALESCE((SELECT CASE WHEN (setting_value_json #>> '{}') ~ '^[0-9]+$' THEN (setting_value_json #>> '{}')::int END
                 FROM platform_settings WHERE setting_key = 'default_balance_chain_id'), 11155111),
       CURRENT_TIMESTAMP + INTERVAL '30 days', 'monthly'
FROM chat_users u
WHERE u.is_platform_paid = TRUE
ON CONFLICT DO NOTHING;

INSERT INTO member_subscriptions (user_id, scope_type, scope_id, chain_id, paid_until, last_period)
SELECT DISTINCT p.user_id, 'group', p.target_id, COALESCE(p.chain_id, 11155111),
       CURRENT_TIMESTAMP + INTERVAL '30 days', 'monthly'
FROM payment_records p
WHERE p.status = 'verified' AND p.purpose = 'group_entry' AND p.target_id IS NOT NULL
ON CONFLICT DO NOTHING;

INSERT INTO member_subscriptions (user_id, scope_type, scope_id, chain_id, paid_until, last_period)
SELECT DISTINCT m.user_id, 'group', m.group_id,
       COALESCE((SELECT CASE WHEN (setting_value_json #>> '{}') ~ '^[0-9]+$' THEN (setting_value_json #>> '{}')::int END
                 FROM platform_settings WHERE setting_key = 'default_balance_chain_id'), 11155111),
       CURRENT_TIMESTAMP + INTERVAL '30 days', 'monthly'
FROM chat_group_members m
JOIN group_access_policies g ON g.group_id = m.group_id
WHERE m.status = 'active' AND g.is_paid = TRUE
ON CONFLICT DO NOTHING;
