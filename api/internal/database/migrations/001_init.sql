-- Nginx Proxy Guard - Initial Schema
-- This file is IDEMPOTENT - safe to run multiple times
-- Uses IF NOT EXISTS for all objects

-- Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ENUM Types (wrapped in DO blocks to handle existing types)
DO $$ BEGIN
    CREATE TYPE public.block_reason AS ENUM (
        'none', 'waf', 'bot_filter', 'rate_limit', 'geo_block', 'exploit_block', 'banned_ip', 'uri_block', 'cloud_provider_challenge', 'cloud_provider_block', 'access_denied', 'filter_subscription'
    );
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.log_severity AS ENUM (
        'debug', 'info', 'notice', 'warn', 'error', 'crit', 'alert', 'emerg'
    );
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.log_type AS ENUM ('access', 'error', 'modsec', 'stream');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.system_log_level AS ENUM ('debug', 'info', 'warn', 'error', 'fatal');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.system_log_source AS ENUM (
        'docker_api', 'docker_nginx', 'docker_db', 'docker_ui', 'health_check',
        'internal', 'scheduler', 'backup', 'certificate', 'audit', 'api_token'
    );
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
CREATE OR REPLACE FUNCTION public.cleanup_expired_challenge_tokens() RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM challenge_tokens
    WHERE expires_at < NOW() - INTERVAL '1 day';
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;
CREATE OR REPLACE FUNCTION public.cleanup_old_logs(retention_days integer DEFAULT 30) RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM logs
    WHERE created_at < NOW() - (retention_days || ' days')::INTERVAL;
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;
CREATE OR REPLACE FUNCTION public.cleanup_system_logs(retention_days integer DEFAULT 7) RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM system_logs
    WHERE created_at < NOW() - (retention_days || ' days')::INTERVAL;
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;
CREATE OR REPLACE FUNCTION public.create_monthly_partitions(table_name text, partition_prefix text, months_ahead integer DEFAULT 3) RETURNS void
    LANGUAGE plpgsql
    AS $$
DECLARE
    start_ts TIMESTAMPTZ;
    end_ts TIMESTAMPTZ;
    partition_name TEXT;
    i INT;
    is_partitioned BOOLEAN;
    is_hypertable BOOLEAN := FALSE;
BEGIN
    -- Check if TimescaleDB hypertable (skip if so - chunks are auto-managed)
    BEGIN
        SELECT EXISTS (
            SELECT 1 FROM timescaledb_information.hypertables
            WHERE hypertable_name = table_name
        ) INTO is_hypertable;
    EXCEPTION WHEN OTHERS THEN
        is_hypertable := FALSE;
    END;

    IF is_hypertable THEN
        RAISE NOTICE 'Table % is a TimescaleDB hypertable, chunks are auto-managed', table_name;
        RETURN;
    END IF;

    -- Check if the table is a native PostgreSQL partitioned table
    SELECT EXISTS (
        SELECT 1 FROM pg_partitioned_table pt
        JOIN pg_class c ON c.oid = pt.partrelid
        WHERE c.relname = table_name
    ) INTO is_partitioned;

    IF NOT is_partitioned THEN
        RAISE NOTICE 'Table % is not a partitioned table, skipping', table_name;
        RETURN;
    END IF;

    -- Always use UTC for partition boundaries to ensure consistency
    -- This prevents timezone detection bugs where pg_get_expr() displays
    -- UTC timestamps in the session's timezone (e.g., +00 displayed as +09 in KST)
    FOR i IN 0..months_ahead LOOP
        -- Calculate first day of month at 00:00:00 UTC
        start_ts := DATE_TRUNC('month',
            (CURRENT_TIMESTAMP AT TIME ZONE 'UTC') + (i || ' months')::INTERVAL
        ) AT TIME ZONE 'UTC';
        end_ts := start_ts + INTERVAL '1 month';
        partition_name := partition_prefix || TO_CHAR(start_ts AT TIME ZONE 'UTC', 'YYYY_MM');

        -- Check if partition already exists
        IF NOT EXISTS (
            SELECT 1 FROM pg_class WHERE relname = partition_name
        ) THEN
            BEGIN
                EXECUTE format(
                    'CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                    partition_name, table_name, start_ts, end_ts
                );
                RAISE NOTICE 'Created partition: % (% to %)', partition_name, start_ts, end_ts;
            EXCEPTION WHEN OTHERS THEN
                -- Log but continue - partition might exist with different name or overlap
                RAISE NOTICE 'Could not create partition %: %', partition_name, SQLERRM;
            END;
        END IF;
    END LOOP;
END;
$$;
CREATE OR REPLACE FUNCTION public.drop_old_partitions(partition_prefix text, retention_months integer DEFAULT 3) RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    partition_record RECORD;
    dropped_count INT := 0;
    cutoff_date DATE;
BEGIN
    cutoff_date := DATE_TRUNC('month', CURRENT_DATE - (retention_months || ' months')::INTERVAL);
    FOR partition_record IN
        SELECT tablename FROM pg_tables
        WHERE tablename LIKE partition_prefix || '%'
        AND tablename NOT LIKE '%_default'
    LOOP
        -- Extract date from partition name and compare
        IF partition_record.tablename < partition_prefix || TO_CHAR(cutoff_date, 'YYYY_MM') THEN
            EXECUTE format('DROP TABLE IF EXISTS %I', partition_record.tablename);
            dropped_count := dropped_count + 1;
            RAISE NOTICE 'Dropped partition: %', partition_record.tablename;
        END IF;
    END LOOP;
    RETURN dropped_count;
END;
$$;
CREATE OR REPLACE FUNCTION public.update_api_tokens_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION public.update_challenge_configs_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION public.update_cloud_providers_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION public.update_updated_at_column() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;
CREATE TABLE IF NOT EXISTS public.access_list_items (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    access_list_id uuid NOT NULL,
    directive character varying(10) NOT NULL,
    address character varying(255) NOT NULL,
    description text,
    sort_order integer DEFAULT 0,
    created_at timestamp with time zone DEFAULT now(),
    hostname character varying(253),
    CONSTRAINT access_list_items_directive_check CHECK (((directive)::text = ANY ((ARRAY['allow'::character varying, 'deny'::character varying])::text[]))),
    CONSTRAINT access_list_items_hostname_check CHECK (hostname IS NULL OR (directive = 'deny' AND address = 'all' AND hostname ~ '^[a-z0-9.-]{1,253}$'))
);
-- Basic auth accounts of an access list (#387). nginx reads the hashes from
-- an htpasswd file the API writes; the hash is SHA-512 crypt.
CREATE TABLE IF NOT EXISTS public.access_list_auth_users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    access_list_id uuid NOT NULL,
    username character varying(64) NOT NULL,
    password_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.access_lists (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    satisfy_any boolean DEFAULT true,
    pass_auth boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.auth_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(255) NOT NULL,
    type character varying(20) DEFAULT 'custom'::character varying NOT NULL,
    provider_url text NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    timeout_ms integer DEFAULT 5000 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    container_name text,
    container_network text,
    container_port integer,
    container_scheme text,
    last_resolved_ip text,
    last_reconcile_at timestamp with time zone,
    last_reconcile_status text,
    last_reconcile_error text,
    reconcile_fail_count integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT auth_providers_type_check CHECK (((type)::text = ANY ((ARRAY['authelia'::character varying, 'authentik'::character varying, 'custom'::character varying])::text[])))
);
CREATE TABLE IF NOT EXISTS public.api_token_usage (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    token_id uuid NOT NULL,
    endpoint character varying(255) NOT NULL,
    method character varying(10) NOT NULL,
    status_code integer,
    client_ip character varying(45),
    user_agent text,
    request_body_size bigint,
    response_time_ms integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.api_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    name character varying(255) NOT NULL,
    token_hash character varying(64) NOT NULL,
    token_prefix character varying(16) NOT NULL,
    permissions jsonb DEFAULT '["*"]'::jsonb NOT NULL,
    allowed_ips text[],
    rate_limit integer DEFAULT 1000,
    expires_at timestamp with time zone,
    last_used_at timestamp with time zone,
    last_used_ip character varying(45),
    use_count bigint DEFAULT 0,
    is_active boolean DEFAULT true NOT NULL,
    revoked_at timestamp with time zone,
    revoked_reason character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid,
    username character varying(255) NOT NULL,
    action character varying(100) NOT NULL,
    resource_type character varying(255),
    resource_id character varying(255),
    resource_name character varying(255),
    details jsonb,
    ip_address character varying(45),
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.auth_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    token_hash character varying(255) NOT NULL,
    ip_address character varying(45),
    user_agent text,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.backups (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    filename character varying(255) NOT NULL,
    file_size bigint DEFAULT 0 NOT NULL,
    file_path character varying(500) NOT NULL,
    includes_config boolean DEFAULT true NOT NULL,
    includes_certificates boolean DEFAULT true NOT NULL,
    includes_database boolean DEFAULT true NOT NULL,
    backup_type character varying(20) DEFAULT 'manual'::character varying NOT NULL,
    description text,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    error_message text,
    checksum_sha256 character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone
);
CREATE TABLE IF NOT EXISTS public.banned_ips (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    ip_address character varying(45) NOT NULL,
    reason character varying(255),
    fail_count integer DEFAULT 0,
    banned_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    is_permanent boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    is_auto_banned boolean DEFAULT false
);
CREATE TABLE IF NOT EXISTS public.bot_filters (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT true,
    block_bad_bots boolean DEFAULT true,
    block_ai_bots boolean DEFAULT false,
    allow_search_engines boolean DEFAULT true,
    custom_blocked_agents text,
    custom_allowed_agents text,
    challenge_suspicious boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    block_suspicious_clients boolean DEFAULT false,
    disable_global boolean DEFAULT false NOT NULL
);
CREATE TABLE IF NOT EXISTS public.global_bot_filters (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    block_bad_bots boolean DEFAULT true,
    block_ai_bots boolean DEFAULT false,
    allow_search_engines boolean DEFAULT true,
    block_suspicious_clients boolean DEFAULT false,
    custom_blocked_agents text,
    custom_allowed_agents text,
    challenge_suspicious boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_bot_filters_singleton ON public.global_bot_filters USING btree ((true));
CREATE TABLE IF NOT EXISTS public.certificates (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    domain_names text[] NOT NULL,
    expires_at timestamp with time zone,
    certificate_path character varying(512),
    private_key_path character varying(512),
    provider character varying(50) DEFAULT 'letsencrypt'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    dns_provider_id uuid,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    acme_account jsonb DEFAULT '{}'::jsonb,
    auto_renew boolean DEFAULT true NOT NULL,
    renewal_attempted_at timestamp with time zone,
    issued_at timestamp with time zone,
    error_message text,
    certificate_pem text,
    private_key_pem text,
    issuer_certificate_pem text,
    key_type character varying(10) DEFAULT 'rsa2048'::character varying NOT NULL
);
COMMENT ON COLUMN public.certificates.status IS 'Certificate status: pending, issued, expired, error, renewing';
COMMENT ON COLUMN public.certificates.acme_account IS 'ACME account registration data';
COMMENT ON COLUMN public.certificates.certificate_pem IS 'Full certificate chain in PEM format';
COMMENT ON COLUMN public.certificates.private_key_pem IS 'Private key in PEM format (encrypted at rest)';
COMMENT ON COLUMN public.certificates.issuer_certificate_pem IS 'Issuer/CA certificate';
CREATE TABLE IF NOT EXISTS public.certificate_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    certificate_id uuid NOT NULL,
    action character varying(50) NOT NULL,
    status character varying(50) NOT NULL,
    message text,
    domain_names text[] NOT NULL,
    provider character varying(50) NOT NULL,
    expires_at timestamp with time zone,
    logs jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);
COMMENT ON TABLE public.certificate_history IS 'Certificate issuance and renewal history';
COMMENT ON COLUMN public.certificate_history.action IS 'Action type: issued, renewed, error, expired';
COMMENT ON COLUMN public.certificate_history.status IS 'Result status: success, error';
COMMENT ON COLUMN public.certificate_history.logs IS 'JSON array of log entries from ACME process';
CREATE TABLE IF NOT EXISTS public.challenge_configs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    enabled boolean DEFAULT true,
    challenge_type character varying(20) DEFAULT 'recaptcha_v2'::character varying,
    site_key character varying(255),
    secret_key character varying(255),
    token_validity integer DEFAULT 86400,
    min_score numeric(3,2) DEFAULT 0.5,
    apply_to character varying(20) DEFAULT 'both'::character varying,
    page_title character varying(255) DEFAULT 'Security Check'::character varying,
    page_message text DEFAULT 'Please complete the security check to continue.'::text,
    theme character varying(10) DEFAULT 'light'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.challenge_logs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    client_ip character varying(45) NOT NULL,
    user_agent text,
    result character varying(20) NOT NULL,
    trigger_reason character varying(255),
    captcha_score numeric(3,2),
    solve_time integer,
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.challenge_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    token_hash character varying(64) NOT NULL,
    client_ip character varying(45) NOT NULL,
    user_agent text,
    challenge_reason character varying(255),
    issued_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone NOT NULL,
    use_count integer DEFAULT 0,
    last_used_at timestamp with time zone,
    revoked boolean DEFAULT false,
    revoked_at timestamp with time zone,
    revoked_reason character varying(255)
);
CREATE TABLE IF NOT EXISTS public.cloud_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(100) NOT NULL,
    slug character varying(50) NOT NULL,
    region character varying(50) NOT NULL,
    description text,
    ip_ranges text[] DEFAULT '{}'::text[] NOT NULL,
    ip_ranges_url character varying(500),
    last_updated timestamp with time zone,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.dashboard_stats_daily (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    day_bucket date NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.dashboard_stats_hourly (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    timed_requests bigint DEFAULT 0 NOT NULL,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.traffic_hourly_backfill (
    id smallint PRIMARY KEY CHECK (id = 1),
    next_hour timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.dashboard_stats_hourly_partitioned (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
)
PARTITION BY RANGE (hour_bucket);
CREATE TABLE IF NOT EXISTS public.dns_providers (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    name character varying(100) NOT NULL,
    provider_type character varying(50) NOT NULL,
    credentials jsonb DEFAULT '{}'::jsonb NOT NULL,
    is_default boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
COMMENT ON TABLE public.dns_providers IS 'Stores DNS provider API credentials for ACME DNS-01 challenges';
COMMENT ON COLUMN public.dns_providers.provider_type IS 'DNS provider type: cloudflare, route53, manual, etc.';
COMMENT ON COLUMN public.dns_providers.credentials IS 'Encrypted JSON containing API tokens/keys';
-- ddns_records: PRIMARY KEY and the FK to dns_providers are added later via
-- ALTER (see the constraint section below), because this pg_dump-style file
-- creates all tables first and only then adds PKs — dns_providers' PK does not
-- exist yet at this point, so an inline FK would fail on a fresh install. (#154)
-- Custom HTML for NPG's own error pages (#335). The API writes each to
-- conf.d/includes/error_pages/<status>.html; nginx serves it in place of the
-- built-in page, with scripts blocked.
CREATE TABLE IF NOT EXISTS public.custom_error_pages (
    status_code integer NOT NULL,
    html text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT custom_error_pages_status_code_check CHECK (status_code = ANY (ARRAY[403, 502, 503, 504]))
);
CREATE TABLE IF NOT EXISTS public.ddns_records (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    hostname character varying(253) NOT NULL,
    dns_provider_id uuid NOT NULL,
    record_type character varying(8) DEFAULT 'A' NOT NULL,
    proxied boolean DEFAULT false NOT NULL,
    ttl integer DEFAULT 1 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    last_ip character varying(45) DEFAULT '' NOT NULL,
    last_synced_at timestamp with time zone,
    last_status character varying(16) DEFAULT '' NOT NULL,
    last_error text DEFAULT '' NOT NULL,
    proxy_host_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ddns_records_hostname_provider ON public.ddns_records (hostname, dns_provider_id);
CREATE TABLE IF NOT EXISTS public.exploit_block_rules (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    category character varying(50) NOT NULL,
    name character varying(100) NOT NULL,
    pattern text NOT NULL,
    pattern_type character varying(20) DEFAULT 'query_string'::character varying NOT NULL,
    description text,
    severity character varying(20) DEFAULT 'warning'::character varying,
    enabled boolean DEFAULT true,
    is_system boolean DEFAULT true,
    sort_order integer DEFAULT 0,
    auto_disabled_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);
COMMENT ON TABLE public.exploit_block_rules IS 'Database-managed exploit blocking rules (replaces hardcoded block_exploits)';
COMMENT ON COLUMN public.exploit_block_rules.pattern_type IS 'Where to apply the pattern: query_string, request_uri, user_agent, request_method';
COMMENT ON COLUMN public.exploit_block_rules.is_system IS 'System rules cannot be deleted, only disabled';
CREATE TABLE IF NOT EXISTS public.fail2ban_configs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT true,
    max_retries integer DEFAULT 5,
    find_time integer DEFAULT 600,
    ban_time integer DEFAULT 3600,
    fail_codes character varying(100) DEFAULT '403'::character varying,
    action character varying(20) DEFAULT 'block'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    use_global boolean DEFAULT false NOT NULL
);
CREATE TABLE IF NOT EXISTS public.geo_restrictions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    mode character varying(20) DEFAULT 'blacklist'::character varying NOT NULL,
    countries text[] DEFAULT '{}'::text[] NOT NULL,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    allowed_ips text[] DEFAULT '{}'::text[],
    challenge_mode boolean DEFAULT false,
    blocked_cloud_providers text[] DEFAULT '{}'::text[],
    challenge_cloud_providers boolean DEFAULT false,
    allow_search_bots_cloud_providers boolean DEFAULT false,
    allow_private_ips boolean DEFAULT true,
    allow_search_bots boolean DEFAULT false,
    disable_global boolean DEFAULT false NOT NULL,
    cloud_disable_global boolean DEFAULT false NOT NULL,
    allowed_hostnames text[] DEFAULT '{}'::text[] NOT NULL,
    CONSTRAINT geo_restrictions_mode_check CHECK (((mode)::text = ANY ((ARRAY['whitelist'::character varying, 'blacklist'::character varying])::text[])))
);
COMMENT ON COLUMN public.geo_restrictions.allowed_ips IS 'IP addresses or CIDR ranges that bypass geo restrictions (priority override)';
COMMENT ON COLUMN public.geo_restrictions.challenge_cloud_providers IS 'If true, show challenge (CAPTCHA) instead of blocking cloud provider IPs';
COMMENT ON COLUMN public.geo_restrictions.disable_global IS 'Host opts out of the global geo default (3-state: inherit/override/disable). See global_geo_restrictions.';
COMMENT ON COLUMN public.geo_restrictions.cloud_disable_global IS 'Host opts out of the global cloud-provider blocking default (separate from disable_global). See global_cloud_providers.';
CREATE TABLE IF NOT EXISTS public.global_cloud_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    blocked_providers text[] DEFAULT '{}'::text[] NOT NULL,
    challenge_mode boolean DEFAULT false,
    allow_search_bots boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_cloud_providers_singleton ON public.global_cloud_providers USING btree ((true));
CREATE TABLE IF NOT EXISTS public.global_geo_restrictions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    mode character varying(20) DEFAULT 'blacklist'::character varying NOT NULL,
    countries text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_ips text[] DEFAULT '{}'::text[],
    allow_private_ips boolean DEFAULT true,
    allow_search_bots boolean DEFAULT false,
    challenge_mode boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    allowed_hostnames text[] DEFAULT '{}'::text[] NOT NULL,
    CONSTRAINT global_geo_restrictions_mode_check CHECK (((mode)::text = ANY ((ARRAY['whitelist'::character varying, 'blacklist'::character varying])::text[])))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_geo_restrictions_singleton ON public.global_geo_restrictions USING btree ((true));
CREATE TABLE IF NOT EXISTS public.geoip_update_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    trigger_type character varying(20) DEFAULT 'manual'::character varying NOT NULL,
    started_at timestamp with time zone DEFAULT now(),
    completed_at timestamp with time zone,
    duration_ms integer,
    database_version character varying(50),
    country_db_size bigint,
    asn_db_size bigint,
    error_message text,
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.global_exploit_rule_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    rule_id uuid NOT NULL,
    uri_pattern text,
    reason text,
    disabled_by character varying(100),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);
COMMENT ON TABLE public.global_exploit_rule_exclusions IS 'Global rule exclusions applying to all hosts';
CREATE TABLE IF NOT EXISTS public.global_settings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    worker_processes integer DEFAULT 0 NOT NULL,
    worker_connections integer DEFAULT 8192 NOT NULL,
    worker_rlimit_nofile integer,
    worker_shutdown_timeout integer,
    multi_accept boolean DEFAULT true NOT NULL,
    use_epoll boolean DEFAULT true NOT NULL,
    sendfile boolean DEFAULT true NOT NULL,
    tcp_nopush boolean DEFAULT true NOT NULL,
    tcp_nodelay boolean DEFAULT true NOT NULL,
    keepalive_timeout integer DEFAULT 65 NOT NULL,
    keepalive_requests integer DEFAULT 1000 NOT NULL,
    types_hash_max_size integer DEFAULT 2048 NOT NULL,
    server_tokens boolean DEFAULT false NOT NULL,
    client_body_buffer_size character varying(20) DEFAULT '16k'::character varying NOT NULL,
    client_header_buffer_size character varying(20) DEFAULT '1k'::character varying NOT NULL,
    client_max_body_size character varying(20) DEFAULT '100m'::character varying NOT NULL,
    large_client_header_buffers character varying(20) DEFAULT '4 8k'::character varying NOT NULL,
    client_body_timeout integer DEFAULT 90 NOT NULL,
    client_header_timeout integer DEFAULT 90 NOT NULL,
    send_timeout integer DEFAULT 90 NOT NULL,
    proxy_connect_timeout integer DEFAULT 90 NOT NULL,
    proxy_send_timeout integer DEFAULT 90 NOT NULL,
    proxy_read_timeout integer DEFAULT 90 NOT NULL,
    gzip_enabled boolean DEFAULT true NOT NULL,
    gzip_vary boolean DEFAULT true NOT NULL,
    gzip_proxied character varying(50) DEFAULT 'any'::character varying NOT NULL,
    gzip_comp_level integer DEFAULT 6 NOT NULL,
    gzip_buffers character varying(20) DEFAULT '16 8k'::character varying NOT NULL,
    gzip_http_version character varying(10) DEFAULT '1.1'::character varying NOT NULL,
    gzip_min_length integer DEFAULT 1000 NOT NULL,
    gzip_types text DEFAULT 'text/plain text/css text/xml text/javascript application/json application/javascript application/xml application/xml+rss application/x-javascript image/svg+xml'::text NOT NULL,
    ssl_protocols character varying(100) DEFAULT 'TLSv1.2 TLSv1.3'::character varying NOT NULL,
    ssl_ciphers text DEFAULT 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305'::text NOT NULL,
    ssl_prefer_server_ciphers boolean DEFAULT true NOT NULL,
    ssl_session_cache character varying(50) DEFAULT 'shared:SSL:10m'::character varying NOT NULL,
    ssl_session_timeout character varying(20) DEFAULT '1d'::character varying NOT NULL,
    ssl_session_tickets boolean DEFAULT false NOT NULL,
    ssl_stapling boolean DEFAULT true NOT NULL,
    ssl_stapling_verify boolean DEFAULT true NOT NULL,
    ssl_ecdh_curve character varying(255) DEFAULT 'X25519MLKEM768:X25519:secp256r1:secp384r1'::character varying NOT NULL,
    access_log_enabled boolean DEFAULT false NOT NULL,
    access_log_strip_query boolean DEFAULT false NOT NULL,
    error_log_level character varying(20) DEFAULT 'warn'::character varying NOT NULL,
    resolver character varying(255) DEFAULT '8.8.8.8 8.8.4.4 valid=300s'::character varying,
    resolver_timeout character varying(20) DEFAULT '5s'::character varying,
    custom_http_config text DEFAULT ''::text,
    custom_stream_config text DEFAULT ''::text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    brotli_enabled boolean DEFAULT true NOT NULL,
    brotli_comp_level integer DEFAULT 6 NOT NULL,
    brotli_types text DEFAULT 'text/plain text/css text/xml text/javascript application/json application/javascript application/xml application/xml+rss image/svg+xml'::text NOT NULL,
    direct_ip_access_action character varying(20) DEFAULT 'allow'::character varying,
    enable_ipv6 boolean DEFAULT true NOT NULL,
    limit_conn_zone_size character varying(10) DEFAULT '10m'::character varying,
    limit_conn_per_ip integer DEFAULT 200,
    limit_conn_enabled boolean DEFAULT false,
    limit_req_zone_size character varying(10) DEFAULT '10m'::character varying,
    limit_req_rate integer DEFAULT 100,
    limit_req_burst integer DEFAULT 200,
    limit_req_enabled boolean DEFAULT false,
    reset_timedout_connection boolean DEFAULT true,
    limit_rate integer DEFAULT 0,
    limit_rate_after character varying(10) DEFAULT '0'::character varying,
    proxy_buffer_size character varying(20) DEFAULT '8k'::character varying NOT NULL,
    proxy_buffers character varying(20) DEFAULT '8 32k'::character varying NOT NULL,
    proxy_busy_buffers_size character varying(20) DEFAULT '128k'::character varying NOT NULL,
    proxy_max_temp_file_size character varying(20) DEFAULT '1024m'::character varying NOT NULL,
    proxy_temp_file_write_size character varying(20) DEFAULT '64k'::character varying NOT NULL,
    proxy_buffering character varying(10) DEFAULT ''::character varying,
    proxy_request_buffering character varying(10) DEFAULT ''::character varying,
    open_file_cache_enabled boolean DEFAULT true NOT NULL,
    open_file_cache_max integer DEFAULT 10000 NOT NULL,
    open_file_cache_inactive character varying(20) DEFAULT '60s'::character varying NOT NULL,
    open_file_cache_valid character varying(20) DEFAULT '30s'::character varying NOT NULL,
    open_file_cache_min_uses integer DEFAULT 2 NOT NULL,
    open_file_cache_errors boolean DEFAULT true NOT NULL,
    brotli_static boolean DEFAULT true NOT NULL,
    connection_upgrade_empty character varying(10) DEFAULT ''::character varying NOT NULL,
    brotli_min_length integer DEFAULT 1000 NOT NULL
);
COMMENT ON COLUMN public.global_settings.worker_connections IS 'Maximum number of simultaneous connections per worker (default: 8192)';
COMMENT ON COLUMN public.global_settings.gzip_min_length IS 'Minimum response size to apply gzip compression (bytes)';
COMMENT ON COLUMN public.global_settings.proxy_buffer_size IS 'Size of the buffer used for the first part of response from upstream';
COMMENT ON COLUMN public.global_settings.proxy_buffers IS 'Number and size of buffers for proxied responses (e.g., "8 32k")';
COMMENT ON COLUMN public.global_settings.open_file_cache_enabled IS 'Enable file descriptor caching for better static file performance';
COMMENT ON COLUMN public.global_settings.brotli_static IS 'Serve pre-compressed .br files if available';
COMMENT ON COLUMN public.global_settings.brotli_min_length IS 'Minimum response size to apply Brotli compression (bytes)';
CREATE TABLE IF NOT EXISTS public.global_uri_blocks (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT true,
    rules jsonb DEFAULT '[]'::jsonb,
    exception_ips text[] DEFAULT '{}'::text[],
    allow_private_ips boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    exception_hostnames text[] DEFAULT '{}'::text[] NOT NULL
);
CREATE TABLE IF NOT EXISTS public.global_waf_policy_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    rule_id character varying(20) NOT NULL,
    rule_category character varying(255),
    rule_description text,
    action character varying(20) NOT NULL,
    reason text,
    changed_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.global_waf_rule_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    rule_id character varying(20) NOT NULL,
    rule_category character varying(255),
    rule_description text,
    reason text,
    disabled_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.host_exploit_rule_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    rule_id uuid NOT NULL,
    uri_pattern text,
    reason text,
    disabled_by character varying(100),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);
COMMENT ON TABLE public.host_exploit_rule_exclusions IS 'Per-host rule exclusions';
CREATE TABLE IF NOT EXISTS public.ip_ban_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    event_type character varying(10) NOT NULL,
    ip_address character varying(45) NOT NULL,
    proxy_host_id uuid,
    domain_name character varying(255),
    reason text,
    source character varying(50) NOT NULL,
    ban_duration integer,
    expires_at timestamp with time zone,
    is_permanent boolean DEFAULT false,
    is_auto boolean DEFAULT false,
    fail_count integer,
    user_id uuid,
    user_email character varying(255),
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.log_settings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    retention_days integer DEFAULT 30 NOT NULL,
    max_logs_per_type bigint,
    auto_cleanup_enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    system_log_retention_days integer DEFAULT 7 NOT NULL,
    enable_docker_logs boolean DEFAULT true NOT NULL,
    filter_health_checks boolean DEFAULT true NOT NULL
);
CREATE TABLE IF NOT EXISTS public.login_attempts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    ip_address character varying(45) NOT NULL,
    username character varying(255),
    success boolean DEFAULT false NOT NULL,
    attempted_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.logs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50)
);
COMMENT ON COLUMN public.logs.geo_country IS 'Country name from GeoIP lookup';
COMMENT ON COLUMN public.logs.geo_country_code IS 'ISO country code (2 letters)';
COMMENT ON COLUMN public.logs.geo_city IS 'City name from GeoIP lookup';
COMMENT ON COLUMN public.logs.geo_asn IS 'Autonomous System Number';
COMMENT ON COLUMN public.logs.geo_org IS 'Organization/ISP name from ASN lookup';
COMMENT ON COLUMN public.logs.exploit_rule IS 'Specific exploit block rule ID (e.g., SQLI-001, RFI-001, VCS-001)';
CREATE TABLE IF NOT EXISTS public.logs_partitioned (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
)
PARTITION BY RANGE (created_at);
COMMENT ON COLUMN public.logs_partitioned.exploit_rule IS 'Specific exploit block rule ID (e.g., SQLI-001, RFI-001, VCS-001)';
CREATE TABLE IF NOT EXISTS public.logs_p2025_12 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_01 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_02 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_03 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_04 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_05 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_06 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_07 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_08 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_09 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_10 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_11 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2026_12 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_01 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_02 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_03 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_04 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_05 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_06 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_07 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_08 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_09 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_10 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_11 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p2027_12 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE TABLE IF NOT EXISTS public.logs_p_default (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    log_type public.log_type NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    host text,
    client_ip inet,
    request_method text,
    request_uri text,
    request_protocol text,
    status_code integer,
    body_bytes_sent bigint,
    request_time double precision,
    upstream_response_time double precision,
    upstream_addr text,
    upstream_status text,
    http_referer text,
    http_user_agent text,
    http_x_forwarded_for text,
    severity public.log_severity,
    error_message text,
    rule_id bigint,
    rule_message text,
    rule_severity text,
    rule_data text,
    attack_type text,
    action_taken text,
    proxy_host_id uuid,
    raw_log text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    geo_country text,
    geo_country_code character varying(2),
    geo_city text,
    geo_asn text,
    geo_org text,
    block_reason public.block_reason DEFAULT 'none'::public.block_reason,
    bot_category text,
    exploit_rule character varying(50),
    server_port integer
);
CREATE OR REPLACE VIEW public.logs_unified AS
 SELECT logs.id,
    logs.log_type,
    logs."timestamp",
    logs.host,
    logs.client_ip,
    logs.geo_country,
    logs.geo_country_code,
    logs.geo_city,
    logs.geo_asn,
    logs.geo_org,
    logs.request_method,
    logs.request_uri,
    logs.request_protocol,
    logs.status_code,
    logs.body_bytes_sent,
    logs.request_time,
    logs.upstream_response_time,
    logs.http_referer,
    logs.http_user_agent,
    logs.http_x_forwarded_for,
    logs.severity,
    logs.error_message,
    logs.rule_id,
    logs.rule_message,
    logs.rule_severity,
    logs.rule_data,
    logs.attack_type,
    logs.action_taken,
    logs.block_reason,
    logs.bot_category,
    logs.proxy_host_id,
    logs.raw_log,
    logs.created_at,
    logs.upstream_addr,
    logs.upstream_status
   FROM public.logs
UNION ALL
 SELECT logs_partitioned.id,
    logs_partitioned.log_type,
    logs_partitioned."timestamp",
    logs_partitioned.host,
    logs_partitioned.client_ip,
    logs_partitioned.geo_country,
    logs_partitioned.geo_country_code,
    logs_partitioned.geo_city,
    logs_partitioned.geo_asn,
    logs_partitioned.geo_org,
    logs_partitioned.request_method,
    logs_partitioned.request_uri,
    logs_partitioned.request_protocol,
    logs_partitioned.status_code,
    logs_partitioned.body_bytes_sent,
    logs_partitioned.request_time,
    logs_partitioned.upstream_response_time,
    logs_partitioned.http_referer,
    logs_partitioned.http_user_agent,
    logs_partitioned.http_x_forwarded_for,
    logs_partitioned.severity,
    logs_partitioned.error_message,
    logs_partitioned.rule_id,
    logs_partitioned.rule_message,
    logs_partitioned.rule_severity,
    logs_partitioned.rule_data,
    logs_partitioned.attack_type,
    logs_partitioned.action_taken,
    logs_partitioned.block_reason,
    logs_partitioned.bot_category,
    logs_partitioned.proxy_host_id,
    logs_partitioned.raw_log,
    logs_partitioned.created_at,
    logs_partitioned.upstream_addr,
    logs_partitioned.upstream_status
   FROM public.logs_partitioned;
CREATE TABLE IF NOT EXISTS public.proxy_host_log_rules (
    proxy_host_id uuid NOT NULL,
    skip_all boolean DEFAULT false NOT NULL,
    skip_statuses text[] DEFAULT '{}'::text[] NOT NULL,
    skip_methods text[] DEFAULT '{}'::text[] NOT NULL,
    skip_paths text[] DEFAULT '{}'::text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.proxy_host_monitor (
    proxy_host_id uuid NOT NULL,
    alerts boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.proxy_host_maintenance (
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    html text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.maintenance_page (
    html text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_maintenance_page_singleton ON public.maintenance_page USING btree ((true));
CREATE TABLE IF NOT EXISTS public.proxy_hosts (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    proxy_type character varying(20) DEFAULT 'http'::character varying NOT NULL,
    domain_names text[] NOT NULL,
    tags text[] DEFAULT '{}'::text[] NOT NULL,
    forward_scheme character varying(10) DEFAULT 'http'::character varying NOT NULL,
    forward_host character varying(255) NOT NULL,
    forward_port integer DEFAULT 80 NOT NULL,
    forward_container_name text,
    forward_container_network text,
    stream_listen_host character varying(255) DEFAULT ''::character varying,
    stream_listen_port integer DEFAULT 0,
    stream_protocol character varying(10) DEFAULT 'tcp'::character varying,
    stream_ssl_preread boolean DEFAULT false NOT NULL,
    stream_accept_proxy_protocol boolean DEFAULT false NOT NULL,
    stream_send_proxy_protocol boolean DEFAULT false NOT NULL,
    stream_proxy_connect_timeout integer DEFAULT 0,
    stream_proxy_timeout integer DEFAULT 0,
    ssl_enabled boolean DEFAULT false NOT NULL,
    ssl_force_https boolean DEFAULT false NOT NULL,
    ssl_http2 boolean DEFAULT true NOT NULL,
    certificate_id uuid,
    allow_websocket_upgrade boolean DEFAULT true NOT NULL,
    cache_enabled boolean DEFAULT false NOT NULL,
    cache_static_only boolean DEFAULT true NOT NULL,
    cache_ttl character varying(20) DEFAULT '7d'::character varying NOT NULL,
    block_exploits boolean DEFAULT true NOT NULL,
    custom_locations jsonb DEFAULT '[]'::jsonb,
    advanced_config text DEFAULT ''::text,
    waf_enabled boolean DEFAULT false NOT NULL,
    waf_mode character varying(20) DEFAULT 'detection'::character varying,
    access_list_id uuid,
    auth_provider_id uuid,
    auth_bypass_paths text[] DEFAULT '{}'::text[],
    enabled boolean DEFAULT true NOT NULL,
    meta jsonb DEFAULT '{}'::jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    ssl_http3 boolean DEFAULT false NOT NULL,
    rate_limit_enabled boolean DEFAULT false,
    fail2ban_enabled boolean DEFAULT false,
    bot_filter_enabled boolean DEFAULT false,
    security_headers_enabled boolean DEFAULT false,
    waf_paranoia_level integer DEFAULT 1,
    waf_anomaly_threshold integer DEFAULT 5,
    block_exploits_exceptions text DEFAULT ''::text,
    proxy_connect_timeout integer DEFAULT 0,
    proxy_send_timeout integer DEFAULT 0,
    proxy_read_timeout integer DEFAULT 0,
    proxy_buffering character varying(10) DEFAULT ''::character varying,
    proxy_request_buffering character varying(10) DEFAULT ''::character varying,
    client_max_body_size character varying(20) DEFAULT ''::character varying,
    proxy_max_temp_file_size character varying(20) DEFAULT ''::character varying,
    is_favorite boolean DEFAULT false NOT NULL,
    config_status character varying(20) DEFAULT 'ok'::character varying NOT NULL,
    config_error text,
    ddns_enabled boolean DEFAULT false NOT NULL,
    ddns_provider_id uuid,
    ddns_proxied boolean DEFAULT false NOT NULL,
    waf_use_global boolean DEFAULT false NOT NULL,
    waf_since timestamp with time zone DEFAULT now() NOT NULL,
    ssl_force_https_pending boolean DEFAULT false NOT NULL,
    CONSTRAINT chk_waf_anomaly_threshold CHECK (((waf_anomaly_threshold >= 1) AND (waf_anomaly_threshold <= 100))),
    CONSTRAINT chk_waf_paranoia_level CHECK (((waf_paranoia_level >= 1) AND (waf_paranoia_level <= 4)))
);
COMMENT ON TABLE public.proxy_hosts IS 'Stores reverse proxy host configurations';
COMMENT ON COLUMN public.proxy_hosts.proxy_type IS 'Proxy mode: http for HTTP/HTTPS reverse proxy, stream for TCP/UDP stream proxy';
COMMENT ON COLUMN public.proxy_hosts.domain_names IS 'Array of domain names that this proxy responds to';
COMMENT ON COLUMN public.proxy_hosts.forward_scheme IS 'Protocol to use when forwarding (http/https)';
COMMENT ON COLUMN public.proxy_hosts.forward_host IS 'Target host to forward requests to';
COMMENT ON COLUMN public.proxy_hosts.forward_port IS 'Target port to forward requests to';
COMMENT ON COLUMN public.proxy_hosts.stream_listen_host IS 'Optional local address for TCP/UDP stream listener';
COMMENT ON COLUMN public.proxy_hosts.stream_listen_port IS 'Local port for TCP/UDP stream listener';
COMMENT ON COLUMN public.proxy_hosts.stream_protocol IS 'Stream transport protocol: tcp or udp';
COMMENT ON COLUMN public.proxy_hosts.stream_ssl_preread IS 'Enable TLS ClientHello preread for SNI-aware TCP stream routing';
COMMENT ON COLUMN public.proxy_hosts.custom_locations IS 'JSON array of custom location blocks';
COMMENT ON COLUMN public.proxy_hosts.advanced_config IS 'Raw nginx config to append to server block';
COMMENT ON COLUMN public.proxy_hosts.ssl_http3 IS 'Enable HTTP/3 (QUIC) support for this proxy host';
COMMENT ON COLUMN public.proxy_hosts.waf_paranoia_level IS 'OWASP CRS paranoia level (1-4). Higher = more rules, more false positives';
COMMENT ON COLUMN public.proxy_hosts.waf_anomaly_threshold IS 'Anomaly score threshold for blocking. Lower = stricter';
COMMENT ON COLUMN public.proxy_hosts.block_exploits_exceptions IS 'Newline-separated regex patterns for URI paths that bypass RFI/exploit blocking. Example: ^/wp-json/';
COMMENT ON COLUMN public.proxy_hosts.cache_static_only IS 'Only cache static assets (js, css, images, fonts) - excludes API paths';
COMMENT ON COLUMN public.proxy_hosts.cache_ttl IS 'Cache duration for static assets (e.g., 1h, 7d, 30m)';
CREATE TABLE IF NOT EXISTS public.rate_limits (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT true,
    requests_per_second integer DEFAULT 10,
    burst_size integer DEFAULT 20,
    zone_size character varying(10) DEFAULT '10m'::character varying,
    limit_by character varying(20) DEFAULT 'ip'::character varying,
    limit_response integer DEFAULT 429,
    whitelist_ips text,
    disable_global boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    whitelist_hostnames text[] DEFAULT '{}'::text[] NOT NULL
);
CREATE TABLE IF NOT EXISTS public.global_rate_limits (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    requests_per_second integer DEFAULT 50,
    burst_size integer DEFAULT 100,
    zone_size character varying(10) DEFAULT '10m'::character varying,
    limit_by character varying(20) DEFAULT 'ip'::character varying,
    limit_response integer DEFAULT 429,
    whitelist_ips text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    whitelist_hostnames text[] DEFAULT '{}'::text[] NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_rate_limits_singleton ON public.global_rate_limits USING btree ((true));
-- Global fail2ban jail (#275): counts failures on requests that matched NO
-- configured host — the catch-all traffic a per-host jail can never see, which
-- is why adding 444 to a host's fail codes does nothing. Bans it creates carry
-- proxy_host_id NULL and therefore apply to every host, so it ships DISABLED
-- with action='log'.
CREATE TABLE IF NOT EXISTS public.global_fail2ban (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    max_retries integer DEFAULT 5 NOT NULL,
    find_time integer DEFAULT 600 NOT NULL,
    ban_time integer DEFAULT 3600 NOT NULL,
    fail_codes character varying(100) DEFAULT '400,444'::character varying NOT NULL,
    action character varying(20) DEFAULT 'log'::character varying NOT NULL,
    ignore_private_ips boolean DEFAULT false NOT NULL,
    no_proxy_confirmed boolean DEFAULT false NOT NULL,
    count_binary_requests boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_fail2ban_singleton ON public.global_fail2ban USING btree ((true));
-- Global WAF default (#198 slice 6): singleton mode/paranoia/threshold that
-- hosts with waf_use_global=true inherit. Service-layer resolution, templates
-- unchanged. Canonical in migration.go.
CREATE TABLE IF NOT EXISTS public.global_waf (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    mode character varying(20) DEFAULT 'detection'::character varying,
    paranoia_level integer DEFAULT 1,
    anomaly_threshold integer DEFAULT 5,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    waf_since timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_global_waf_anomaly_threshold CHECK (((anomaly_threshold >= 1) AND (anomaly_threshold <= 100))),
    CONSTRAINT chk_global_waf_paranoia_level CHECK (((paranoia_level >= 1) AND (paranoia_level <= 4)))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_waf_singleton ON public.global_waf USING btree ((true));
-- Cloudflare Tunnel (Phase 1 token mode): singleton connector setting — the
-- user pastes a connector token from the Cloudflare Zero Trust dashboard;
-- ingress/DNS are managed there. mode reserved for Phase 2 ('managed').
-- Canonical in migration.go.
CREATE TABLE IF NOT EXISTS public.cloudflare_tunnel (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    token text DEFAULT ''::text NOT NULL,
    mode character varying(20) DEFAULT 'token'::character varying NOT NULL,
    api_token text DEFAULT ''::text NOT NULL,
    catchall_enabled boolean DEFAULT false NOT NULL,
    catchall_applied_service text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT chk_cloudflare_tunnel_mode CHECK (((mode)::text = ANY ((ARRAY['token'::character varying, 'managed'::character varying])::text[])))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cloudflare_tunnel_singleton ON public.cloudflare_tunnel USING btree ((true));
CREATE TABLE IF NOT EXISTS public.log_filter_presets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    log_type text DEFAULT 'access'::text NOT NULL,
    filter jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT log_filter_presets_pkey PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS idx_log_filter_presets_log_type ON public.log_filter_presets USING btree (log_type);
CREATE TABLE IF NOT EXISTS public.redirect_hosts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    domain_names text[] DEFAULT '{}'::text[] NOT NULL,
    forward_scheme character varying(10) DEFAULT 'auto'::character varying NOT NULL,
    forward_domain_name character varying(255) NOT NULL,
    forward_path character varying(1024) DEFAULT ''::character varying,
    preserve_path boolean DEFAULT true,
    redirect_code integer DEFAULT 301,
    ssl_enabled boolean DEFAULT false,
    certificate_id uuid,
    ssl_force_https boolean DEFAULT true,
    enabled boolean DEFAULT true,
    block_exploits boolean DEFAULT false,
    meta jsonb DEFAULT '{}'::jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT redirect_hosts_redirect_code_check CHECK ((redirect_code = ANY (ARRAY[301, 302, 307, 308])))
);
-- Note: schema_migrations table is created by migration.go, not here
CREATE TABLE IF NOT EXISTS public.security_headers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT true,
    hsts_enabled boolean DEFAULT true,
    hsts_max_age integer DEFAULT 31536000,
    hsts_include_subdomains boolean DEFAULT true,
    hsts_preload boolean DEFAULT false,
    x_frame_options character varying(100) DEFAULT 'SAMEORIGIN'::character varying,
    x_content_type_options boolean DEFAULT true,
    x_xss_protection boolean DEFAULT true,
    referrer_policy character varying(50) DEFAULT 'strict-origin-when-cross-origin'::character varying,
    content_security_policy text,
    permissions_policy text,
    custom_headers jsonb,
    disable_global boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.global_security_headers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    hsts_enabled boolean DEFAULT true,
    hsts_max_age integer DEFAULT 31536000,
    hsts_include_subdomains boolean DEFAULT true,
    hsts_preload boolean DEFAULT false,
    x_frame_options character varying(50) DEFAULT 'SAMEORIGIN'::character varying,
    x_content_type_options boolean DEFAULT true,
    x_xss_protection boolean DEFAULT true,
    referrer_policy character varying(100) DEFAULT 'strict-origin-when-cross-origin'::character varying,
    content_security_policy text,
    permissions_policy text,
    custom_headers jsonb DEFAULT '{}'::jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_security_headers_singleton ON public.global_security_headers USING btree ((true));
CREATE TABLE IF NOT EXISTS public.settings (
    key character varying(255) NOT NULL,
    value jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.stats_hourly_p2025_12 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.stats_hourly_p2026_01 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.stats_hourly_p2026_02 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.stats_hourly_p2026_03 (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.stats_hourly_p_default (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    hour_bucket timestamp with time zone NOT NULL,
    total_requests bigint DEFAULT 0 NOT NULL,
    status_2xx bigint DEFAULT 0 NOT NULL,
    status_3xx bigint DEFAULT 0 NOT NULL,
    status_4xx bigint DEFAULT 0 NOT NULL,
    status_5xx bigint DEFAULT 0 NOT NULL,
    avg_response_time double precision DEFAULT 0,
    max_response_time double precision DEFAULT 0,
    min_response_time double precision DEFAULT 0,
    p95_response_time double precision DEFAULT 0,
    p99_response_time double precision DEFAULT 0,
    bytes_sent bigint DEFAULT 0 NOT NULL,
    bytes_received bigint DEFAULT 0 NOT NULL,
    waf_blocked bigint DEFAULT 0 NOT NULL,
    waf_detected bigint DEFAULT 0 NOT NULL,
    rate_limited bigint DEFAULT 0 NOT NULL,
    bot_blocked bigint DEFAULT 0 NOT NULL,
    top_countries jsonb DEFAULT '{}'::jsonb,
    top_paths jsonb DEFAULT '[]'::jsonb,
    top_ips jsonb DEFAULT '[]'::jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.system_health (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    nginx_status character varying(20) DEFAULT 'unknown'::character varying NOT NULL,
    nginx_workers integer DEFAULT 0,
    nginx_connections_active integer DEFAULT 0,
    nginx_connections_reading integer DEFAULT 0,
    nginx_connections_writing integer DEFAULT 0,
    nginx_connections_waiting integer DEFAULT 0,
    db_status character varying(20) DEFAULT 'unknown'::character varying NOT NULL,
    db_connections integer DEFAULT 0,
    cpu_usage double precision DEFAULT 0,
    memory_usage double precision DEFAULT 0,
    disk_usage double precision DEFAULT 0,
    certs_total integer DEFAULT 0,
    certs_expiring_soon integer DEFAULT 0,
    certs_expired integer DEFAULT 0,
    upstreams_total integer DEFAULT 0,
    upstreams_healthy integer DEFAULT 0,
    upstreams_unhealthy integer DEFAULT 0,
    memory_total bigint DEFAULT 0,
    memory_used bigint DEFAULT 0,
    disk_total bigint DEFAULT 0,
    disk_used bigint DEFAULT 0,
    disk_path character varying(255) DEFAULT '/'::character varying,
    network_in bigint DEFAULT 0,
    network_out bigint DEFAULT 0,
    uptime_seconds bigint DEFAULT 0,
    hostname character varying(255) DEFAULT ''::character varying,
    os character varying(255) DEFAULT ''::character varying,
    platform character varying(100) DEFAULT ''::character varying,
    kernel_version character varying(255) DEFAULT ''::character varying
);
CREATE TABLE IF NOT EXISTS public.system_logs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    source public.system_log_source NOT NULL,
    level public.system_log_level DEFAULT 'info'::public.system_log_level NOT NULL,
    message text NOT NULL,
    details jsonb,
    container_name character varying(100),
    component character varying(100),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.system_settings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    geoip_enabled boolean DEFAULT false NOT NULL,
    maxmind_license_key character varying(255) DEFAULT ''::character varying,
    maxmind_account_id character varying(100) DEFAULT ''::character varying,
    geoip_auto_update boolean DEFAULT true NOT NULL,
    geoip_update_interval character varying(20) DEFAULT '7d'::character varying NOT NULL,
    geoip_last_updated timestamp with time zone,
    geoip_database_version character varying(100) DEFAULT ''::character varying,
    acme_enabled boolean DEFAULT true NOT NULL,
    acme_email character varying(255) DEFAULT ''::character varying,
    acme_staging boolean DEFAULT false NOT NULL,
    acme_auto_renew boolean DEFAULT true NOT NULL,
    acme_renew_days_before integer DEFAULT 30 NOT NULL,
    acme_dns_provider character varying(50) DEFAULT ''::character varying,
    acme_dns_credentials jsonb DEFAULT '{}'::jsonb,
    notification_email character varying(255) DEFAULT ''::character varying,
    notify_cert_expiry boolean DEFAULT true NOT NULL,
    notify_cert_expiry_days integer DEFAULT 14 NOT NULL,
    notify_security_events boolean DEFAULT true NOT NULL,
    notify_backup_complete boolean DEFAULT false NOT NULL,
    log_retention_days integer DEFAULT 30 NOT NULL,
    stats_retention_days integer DEFAULT 90 NOT NULL,
    backup_retention_count integer DEFAULT 10 NOT NULL,
    auto_backup_enabled boolean DEFAULT false NOT NULL,
    auto_backup_schedule character varying(50) DEFAULT '0 2 * * *'::character varying,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    access_log_retention_days integer DEFAULT 1095 NOT NULL,
    waf_log_retention_days integer DEFAULT 90 NOT NULL,
    error_log_retention_days integer DEFAULT 30 NOT NULL,
    system_log_retention_days integer DEFAULT 30 NOT NULL,
    audit_log_retention_days integer DEFAULT 1095 NOT NULL,
    raw_log_enabled boolean DEFAULT true NOT NULL,
    raw_log_retention_days integer DEFAULT 7 NOT NULL,
    raw_log_max_size_mb integer DEFAULT 100 NOT NULL,
    raw_log_rotate_count integer DEFAULT 5 NOT NULL,
    raw_log_compress_rotated boolean DEFAULT true NOT NULL,
    raw_log_archive_enabled boolean DEFAULT false NOT NULL,
    raw_log_archive_retention_days integer DEFAULT 365 NOT NULL,
    bot_filter_default_enabled boolean DEFAULT false,
    bot_filter_default_block_bad_bots boolean DEFAULT true,
    bot_filter_default_block_ai_bots boolean DEFAULT false,
    bot_filter_default_allow_search_engines boolean DEFAULT true,
    bot_filter_default_challenge_suspicious boolean DEFAULT false,
    bot_filter_default_custom_blocked_agents text DEFAULT ''::text,
    bot_list_bad_bots text DEFAULT 'AhrefsBot
SemrushBot
DotBot
MJ12bot
BLEXBot
DataForSeoBot
serpstatbot
AspiegelBot
BacklinkCrawler
Exabot
Screaming Frog
MegaIndex
LinkpadBot
Nimbostratus-Bot
TurnitinBot
PetalBot
Seekport Crawler
Bytespider
MauiBot
Sogou web spider
YandexBot
Baiduspider'::text,
    bot_list_ai_bots text DEFAULT 'GPTBot
ChatGPT-User
Claude-Web
ClaudeBot
anthropic-ai
Amazonbot
CCBot
Google-Extended
FacebookBot
PerplexityBot
YouBot
Cohere-ai'::text,
    bot_list_search_engines text DEFAULT 'Googlebot
Bingbot
DuckDuckBot
Slurp
facebot
Twitterbot
LinkedInBot
WhatsApp
TelegramBot
Discordbot
Slackbot
Applebot'::text,
    bot_list_suspicious_clients text DEFAULT 'curl
Wget
libwww-perl
python-requests
Python-urllib
Python-httpx
httpx
aiohttp
Java
Go-http-client
Go-http
http_requester
HttpClient
Apache-HttpClient
okhttp
node-fetch
axios
got
request
fetch
urllib
http.client
requests
scrapy
mechanize
phantom
headless
puppeteer
playwright
selenium
chromedriver
geckodriver'::text,
    bot_filter_default_block_suspicious_clients boolean DEFAULT false,
    waf_auto_ban_enabled boolean DEFAULT false,
    waf_auto_ban_threshold integer DEFAULT 10,
    waf_auto_ban_window integer DEFAULT 300,
    waf_auto_ban_duration integer DEFAULT 3600,
    direct_ip_access_action character varying(20) DEFAULT 'allow'::character varying,
    system_logs_enabled boolean DEFAULT true NOT NULL,
    system_logs_levels jsonb DEFAULT '{"npg-db": "warn", "npg-ui": "warn", "npg-api": "info", "npg-proxy": "info"}'::jsonb,
    system_logs_exclude_patterns text[] DEFAULT ARRAY['/health'::text, '/nginx_status'::text, '/.well-known/'::text, 'HEAD /'::text],
    system_logs_stdout_excluded text[] DEFAULT ARRAY['npg-proxy'::text],
    ui_font_family character varying(50) DEFAULT 'system'::character varying,
    ui_error_page_language character varying(10) DEFAULT 'auto'::character varying,
    instance_name character varying(32) DEFAULT ''::character varying NOT NULL,
    global_block_exploits_exceptions text DEFAULT '^/wp-json/
^/api/v1/challenge/
^/wp-admin/admin-ajax.php
^/webapi/'::text,
    global_trusted_ips text DEFAULT '',
    global_trusted_ips_bypass_waf boolean DEFAULT false NOT NULL,
    ddns_check_interval_minutes integer DEFAULT 5 NOT NULL,
    trusted_proxy_cidrs text DEFAULT ''::text NOT NULL,
    trusted_proxy_preset text DEFAULT 'none'::text NOT NULL,
    real_ip_header text DEFAULT 'X-Forwarded-For'::text NOT NULL,
    dns_entry_settings jsonb DEFAULT '{}'::jsonb NOT NULL,
    global_trusted_hostnames text[] DEFAULT '{}'::text[] NOT NULL
);
COMMENT ON COLUMN public.system_settings.access_log_retention_days IS 'Retention period for access logs in days (default: 3 years)';
COMMENT ON COLUMN public.system_settings.waf_log_retention_days IS 'Retention period for WAF/ModSecurity logs in days (default: 3 months)';
COMMENT ON COLUMN public.system_settings.error_log_retention_days IS 'Retention period for error logs in days (default: 1 month)';
COMMENT ON COLUMN public.system_settings.system_log_retention_days IS 'Retention period for system logs in days (default: 1 month)';
COMMENT ON COLUMN public.system_settings.audit_log_retention_days IS 'Retention period for admin audit logs in days (default: 3 years)';
COMMENT ON COLUMN public.system_settings.raw_log_enabled IS 'Enable raw nginx log file storage (in addition to database logging)';
COMMENT ON COLUMN public.system_settings.raw_log_retention_days IS 'Rotated raw log files older than this many days are deleted at the next rotation (logrotate maxage; 1-3650, default: 7 days)';
COMMENT ON COLUMN public.system_settings.raw_log_max_size_mb IS 'A raw log larger than this is rotated at the next hourly check, besides the daily rotation (MB; 10-10240, default: 100MB)';
COMMENT ON COLUMN public.system_settings.raw_log_rotate_count IS 'Deprecated: no longer rendered into the logrotate config (retention is by age); kept for older clients and backups (1-100000, default: 5)';
COMMENT ON COLUMN public.system_settings.raw_log_compress_rotated IS 'Compress rotated log files with gzip (default: true)';
COMMENT ON COLUMN public.system_settings.raw_log_archive_enabled IS 'Move settled rotated raw logs to the archive directory (NPG_RAW_LOG_ARCHIVE_DIR, default /archive) once it is initialised (default: false)';
COMMENT ON COLUMN public.system_settings.raw_log_archive_retention_days IS 'Archived raw logs older than this many days, by the time in their name, are deleted from the archive (1-3650, default: 365)';
COMMENT ON COLUMN public.system_settings.global_block_exploits_exceptions IS 'Global regex patterns for URI paths that bypass RFI/exploit blocking (one per line). Applied to all hosts with block_exploits enabled.';
CREATE TABLE IF NOT EXISTS public.upstream_servers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    upstream_id uuid NOT NULL,
    address character varying(255) NOT NULL,
    port integer DEFAULT 80,
    weight integer DEFAULT 1,
    max_fails integer DEFAULT 3,
    fail_timeout integer DEFAULT 30,
    is_backup boolean DEFAULT false,
    is_down boolean DEFAULT false,
    is_healthy boolean DEFAULT true,
    last_check_at timestamp with time zone,
    last_error text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.upstreams (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    name character varying(255) NOT NULL,
    scheme character varying(10) DEFAULT 'http'::character varying NOT NULL,
    servers jsonb DEFAULT '[]'::jsonb NOT NULL,
    load_balance character varying(20) DEFAULT 'round_robin'::character varying,
    health_check_enabled boolean DEFAULT false,
    health_check_interval integer DEFAULT 30,
    health_check_timeout integer DEFAULT 5,
    health_check_path character varying(255) DEFAULT '/'::character varying,
    health_check_expected_status integer DEFAULT 200,
    keepalive integer DEFAULT 32,
    is_healthy boolean DEFAULT true,
    last_check_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.uri_blocks (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT true,
    rules jsonb DEFAULT '[]'::jsonb,
    exception_ips text[] DEFAULT '{}'::text[],
    allow_private_ips boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    exception_hostnames text[] DEFAULT '{}'::text[] NOT NULL
);
CREATE TABLE IF NOT EXISTS public.users (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    email character varying(255) NOT NULL,
    password_hash character varying(255) NOT NULL,
    name character varying(255),
    role character varying(50) DEFAULT 'user'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    username character varying(255) NOT NULL,
    is_initial_setup boolean DEFAULT true NOT NULL,
    last_login_at timestamp with time zone,
    last_login_ip character varying(45),
    login_count integer DEFAULT 0 NOT NULL,
    totp_secret character varying(255),
    totp_enabled boolean DEFAULT false NOT NULL,
    totp_verified_at timestamp with time zone,
    backup_codes text[],
    language character varying(10) DEFAULT 'ko'::character varying,
    font_family character varying(100) DEFAULT 'system'::character varying,
    role_id uuid,
    must_change_password boolean DEFAULT false NOT NULL
);
-- RBAC (#222). Roles are named permission sets; role_permissions holds the
-- area:verb strings defined in model/permission.go. Constraints and the FK from
-- users live in the ALTER section below, because a fresh install runs this file
-- top to bottom and users is created before roles.
CREATE TABLE IF NOT EXISTS public.roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(64) NOT NULL,
    description text,
    is_superuser boolean DEFAULT false NOT NULL,
    is_builtin boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE IF NOT EXISTS public.role_permissions (
    role_id uuid NOT NULL,
    permission character varying(64) NOT NULL
);
-- OIDC SSO for the admin panel (#227). Distinct from auth_providers, which
-- protects PROXIED HOSTS with ForwardAuth; these rows let someone sign in to
-- THIS panel. Foreign keys live in the ALTER section below.
CREATE TABLE IF NOT EXISTS public.sso_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    slug character varying(32) NOT NULL,
    name character varying(64) NOT NULL,
    issuer_url text NOT NULL,
    client_id text NOT NULL,
    client_secret text NOT NULL,
    scopes text DEFAULT 'openid profile email'::text NOT NULL,
    callback_base_url text,
    enabled boolean DEFAULT true NOT NULL,
    allow_jit boolean DEFAULT false NOT NULL,
    -- Linking an SSO identity to an EXISTING account normally requires the
    -- provider to assert email_verified. Authentik 2025.10 changed its default
    -- scope mapping to send false (their issue #16205), which refuses every
    -- such link. This lets an operator who controls the provider vouch for its
    -- addresses instead. Off by default: on, anyone able to set an arbitrary
    -- email at that provider can sign in as the NPG account holding it. (#248)
    trust_provider_email boolean DEFAULT false NOT NULL,
    allowed_email_domains text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_emails text[] DEFAULT '{}'::text[] NOT NULL,
    group_claim character varying(64) DEFAULT 'groups'::character varying NOT NULL,
    required_group text,
    default_role_id uuid,
    group_role_mappings jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
-- One row per (provider, IdP subject). The subject is the stable identifier;
-- email is kept only for display and can change at the IdP.
CREATE TABLE IF NOT EXISTS public.user_identities (
    provider_id uuid NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL,
    email text,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
-- Short-lived CSRF/PKCE state. Server-side rather than a cookie: the panel may
-- be served over plain HTTP on a LAN, where SameSite/Secure cookies are a trap.
CREATE TABLE IF NOT EXISTS public.sso_login_states (
    state character varying(64) NOT NULL,
    provider_id uuid NOT NULL,
    nonce character varying(64) NOT NULL,
    code_verifier character varying(128) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL
);
-- Notifications (#221). notification_channels is configuration; state and outbox
-- are runtime. Foreign keys live in the ALTER section below.
CREATE TABLE IF NOT EXISTS public.notification_channels (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(64) NOT NULL,
    type character varying(16) NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    events text[] DEFAULT '{}'::text[] NOT NULL,
    digest_events text[] DEFAULT '{}'::text[] NOT NULL,
    rich_format boolean DEFAULT true NOT NULL,
    language character varying(8) DEFAULT 'en'::character varying NOT NULL,
    dashboard_url text,
    digest_enabled boolean DEFAULT false NOT NULL,
    digest_hour smallint DEFAULT 9 NOT NULL,
    allow_private_target boolean DEFAULT false NOT NULL,
    template text,
    last_success_at timestamp with time zone,
    last_error_at timestamp with time zone,
    last_error text,
    consecutive_failures integer DEFAULT 0 NOT NULL,
    last_digest_on date,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
-- Edge triggering lives here: one row per thing that can be broken, so a failure
-- that repeats every six hours produces one message rather than four a day.
CREATE TABLE IF NOT EXISTS public.notification_state (
    event_key character varying(64) NOT NULL,
    subject character varying(255) NOT NULL,
    subject_label character varying(255),
    state character varying(16) NOT NULL,
    since timestamp with time zone DEFAULT now() NOT NULL,
    last_detail text
);
CREATE TABLE IF NOT EXISTS public.notification_outbox (
    id bigserial NOT NULL,
    channel_id uuid NOT NULL,
    event_key character varying(64) NOT NULL,
    payload jsonb NOT NULL,
    status character varying(16) DEFAULT 'queued'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone
);
CREATE TABLE IF NOT EXISTS public.waf_policy_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    rule_id integer NOT NULL,
    rule_category character varying(100),
    rule_description text,
    action character varying(20) NOT NULL,
    reason text,
    changed_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);
COMMENT ON TABLE public.waf_policy_history IS 'Audit log for WAF policy changes';
COMMENT ON COLUMN public.waf_policy_history.action IS 'disabled: rule was disabled, enabled: rule was re-enabled';
CREATE TABLE IF NOT EXISTS public.waf_rule_change_events (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    rule_id character varying(20) NOT NULL,
    action character varying(20) NOT NULL,
    rule_category character varying(255),
    rule_description text,
    reason text,
    changed_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.waf_rule_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid NOT NULL,
    rule_id integer NOT NULL,
    rule_category character varying(100),
    rule_description text,
    reason text,
    disabled_by character varying(255),
    scope_type character varying(16) DEFAULT 'host'::character varying NOT NULL,
    scope_value text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now()
);
COMMENT ON TABLE public.waf_rule_exclusions IS 'Per-host WAF rule exclusions for OWASP CRS rules';
COMMENT ON COLUMN public.waf_rule_exclusions.scope_type IS 'host = rule off for the whole host; uri = off under a path prefix; param = one argument dropped from the rule targets';
COMMENT ON COLUMN public.waf_rule_exclusions.rule_id IS 'OWASP CRS rule ID (e.g., 941100)';
COMMENT ON COLUMN public.waf_rule_exclusions.rule_category IS 'Rule category like XSS, SQLI, RCE, etc.';
CREATE TABLE IF NOT EXISTS public.waf_rule_snapshot_details (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    snapshot_id uuid NOT NULL,
    rule_id character varying(20) NOT NULL,
    rule_category character varying(255),
    rule_description text,
    is_disabled boolean DEFAULT false,
    reason text
);
CREATE TABLE IF NOT EXISTS public.waf_rule_snapshots (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    proxy_host_id uuid,
    version_number integer NOT NULL,
    snapshot_name character varying(255),
    rule_engine character varying(20),
    paranoia_level integer,
    anomaly_threshold integer,
    total_rules integer DEFAULT 0,
    disabled_rules integer DEFAULT 0,
    change_description text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2025_12 FOR VALUES FROM ('2025-12-01 00:00:00+00') TO ('2026-01-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_01 FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-02-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_02 FOR VALUES FROM ('2026-02-01 00:00:00+00') TO ('2026-03-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_03 FOR VALUES FROM ('2026-03-01 00:00:00+00') TO ('2026-04-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_04 FOR VALUES FROM ('2026-04-01 00:00:00+00') TO ('2026-05-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_05 FOR VALUES FROM ('2026-05-01 00:00:00+00') TO ('2026-06-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_06 FOR VALUES FROM ('2026-06-01 00:00:00+00') TO ('2026-07-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_07 FOR VALUES FROM ('2026-07-01 00:00:00+00') TO ('2026-08-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_08 FOR VALUES FROM ('2026-08-01 00:00:00+00') TO ('2026-09-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_09 FOR VALUES FROM ('2026-09-01 00:00:00+00') TO ('2026-10-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_10 FOR VALUES FROM ('2026-10-01 00:00:00+00') TO ('2026-11-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_11 FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2026_12 FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_01 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_02 FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_03 FOR VALUES FROM ('2027-03-01 00:00:00+00') TO ('2027-04-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_04 FOR VALUES FROM ('2027-04-01 00:00:00+00') TO ('2027-05-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_05 FOR VALUES FROM ('2027-05-01 00:00:00+00') TO ('2027-06-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_06 FOR VALUES FROM ('2027-06-01 00:00:00+00') TO ('2027-07-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_07 FOR VALUES FROM ('2027-07-01 00:00:00+00') TO ('2027-08-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_08 FOR VALUES FROM ('2027-08-01 00:00:00+00') TO ('2027-09-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_09 FOR VALUES FROM ('2027-09-01 00:00:00+00') TO ('2027-10-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_10 FOR VALUES FROM ('2027-10-01 00:00:00+00') TO ('2027-11-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_11 FOR VALUES FROM ('2027-11-01 00:00:00+00') TO ('2027-12-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p2027_12 FOR VALUES FROM ('2027-12-01 00:00:00+00') TO ('2028-01-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.logs_partitioned ATTACH PARTITION public.logs_p_default DEFAULT; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned ATTACH PARTITION public.stats_hourly_p2025_12 FOR VALUES FROM ('2025-12-01 00:00:00+00') TO ('2026-01-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned ATTACH PARTITION public.stats_hourly_p2026_01 FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-02-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned ATTACH PARTITION public.stats_hourly_p2026_02 FOR VALUES FROM ('2026-02-01 00:00:00+00') TO ('2026-03-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned ATTACH PARTITION public.stats_hourly_p2026_03 FOR VALUES FROM ('2026-03-01 00:00:00+00') TO ('2026-04-01 00:00:00+00'); EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned ATTACH PARTITION public.stats_hourly_p_default DEFAULT; EXCEPTION WHEN OTHERS THEN NULL; END $$;
ALTER TABLE ONLY public.access_list_items
    ADD CONSTRAINT access_list_items_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.access_list_auth_users
    ADD CONSTRAINT access_list_auth_users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.access_lists
    ADD CONSTRAINT access_lists_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.auth_providers
    ADD CONSTRAINT auth_providers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.api_token_usage
    ADD CONSTRAINT api_token_usage_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_token_hash_key UNIQUE (token_hash);
ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.backups
    ADD CONSTRAINT backups_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.banned_ips
    ADD CONSTRAINT banned_ips_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.bot_filters
    ADD CONSTRAINT bot_filters_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.bot_filters
    ADD CONSTRAINT bot_filters_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.certificates
    ADD CONSTRAINT certificates_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.certificate_history
    ADD CONSTRAINT certificate_history_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.challenge_configs
    ADD CONSTRAINT challenge_configs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.challenge_configs
    ADD CONSTRAINT challenge_configs_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.challenge_logs
    ADD CONSTRAINT challenge_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.challenge_tokens
    ADD CONSTRAINT challenge_tokens_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.cloud_providers
    ADD CONSTRAINT cloud_providers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.cloud_providers
    ADD CONSTRAINT cloud_providers_slug_key UNIQUE (slug);
ALTER TABLE ONLY public.dashboard_stats_daily
    ADD CONSTRAINT dashboard_stats_daily_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.dashboard_stats_daily
    ADD CONSTRAINT dashboard_stats_daily_proxy_host_id_day_bucket_key UNIQUE (proxy_host_id, day_bucket);
ALTER TABLE ONLY public.dashboard_stats_hourly_partitioned
    ADD CONSTRAINT dashboard_stats_hourly_partitioned_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.dashboard_stats_hourly
    ADD CONSTRAINT dashboard_stats_hourly_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.dashboard_stats_hourly
    ADD CONSTRAINT dashboard_stats_hourly_proxy_host_id_hour_bucket_key UNIQUE (proxy_host_id, hour_bucket);
ALTER TABLE ONLY public.dns_providers
    ADD CONSTRAINT dns_providers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.ddns_records
    ADD CONSTRAINT ddns_records_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.custom_error_pages
    ADD CONSTRAINT custom_error_pages_pkey PRIMARY KEY (status_code);
ALTER TABLE ONLY public.exploit_block_rules
    ADD CONSTRAINT exploit_block_rules_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.fail2ban_configs
    ADD CONSTRAINT fail2ban_configs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.fail2ban_configs
    ADD CONSTRAINT fail2ban_configs_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.geo_restrictions
    ADD CONSTRAINT geo_restrictions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.geo_restrictions
    ADD CONSTRAINT geo_restrictions_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.geoip_update_history
    ADD CONSTRAINT geoip_update_history_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_exploit_rule_exclusions
    ADD CONSTRAINT global_exploit_rule_exclusions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_settings
    ADD CONSTRAINT global_settings_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_uri_blocks
    ADD CONSTRAINT global_uri_blocks_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_waf_policy_history
    ADD CONSTRAINT global_waf_policy_history_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_waf_rule_exclusions
    ADD CONSTRAINT global_waf_rule_exclusions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.global_waf_rule_exclusions
    ADD CONSTRAINT global_waf_rule_exclusions_rule_id_key UNIQUE (rule_id);
ALTER TABLE ONLY public.host_exploit_rule_exclusions
    ADD CONSTRAINT host_exploit_rule_exclusions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.ip_ban_history
    ADD CONSTRAINT ip_ban_history_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.log_settings
    ADD CONSTRAINT log_settings_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.login_attempts
    ADD CONSTRAINT login_attempts_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.logs_partitioned
    ADD CONSTRAINT logs_partitioned_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2025_12
    ADD CONSTRAINT logs_p2025_12_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_01
    ADD CONSTRAINT logs_p2026_01_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_02
    ADD CONSTRAINT logs_p2026_02_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_03
    ADD CONSTRAINT logs_p2026_03_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_04
    ADD CONSTRAINT logs_p2026_04_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_05
    ADD CONSTRAINT logs_p2026_05_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_06
    ADD CONSTRAINT logs_p2026_06_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_07
    ADD CONSTRAINT logs_p2026_07_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_08
    ADD CONSTRAINT logs_p2026_08_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_09
    ADD CONSTRAINT logs_p2026_09_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_10
    ADD CONSTRAINT logs_p2026_10_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_11
    ADD CONSTRAINT logs_p2026_11_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2026_12
    ADD CONSTRAINT logs_p2026_12_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_01
    ADD CONSTRAINT logs_p2027_01_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_02
    ADD CONSTRAINT logs_p2027_02_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_03
    ADD CONSTRAINT logs_p2027_03_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_04
    ADD CONSTRAINT logs_p2027_04_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_05
    ADD CONSTRAINT logs_p2027_05_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_06
    ADD CONSTRAINT logs_p2027_06_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_07
    ADD CONSTRAINT logs_p2027_07_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_08
    ADD CONSTRAINT logs_p2027_08_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_09
    ADD CONSTRAINT logs_p2027_09_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_10
    ADD CONSTRAINT logs_p2027_10_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_11
    ADD CONSTRAINT logs_p2027_11_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p2027_12
    ADD CONSTRAINT logs_p2027_12_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs_p_default
    ADD CONSTRAINT logs_p_default_pkey PRIMARY KEY (id, created_at);
ALTER TABLE ONLY public.logs
    ADD CONSTRAINT logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.proxy_host_log_rules
    ADD CONSTRAINT proxy_host_log_rules_pkey PRIMARY KEY (proxy_host_id);
ALTER TABLE ONLY public.proxy_host_monitor
    ADD CONSTRAINT proxy_host_monitor_pkey PRIMARY KEY (proxy_host_id);
ALTER TABLE ONLY public.proxy_host_maintenance
    ADD CONSTRAINT proxy_host_maintenance_pkey PRIMARY KEY (proxy_host_id);
ALTER TABLE ONLY public.proxy_hosts
    ADD CONSTRAINT proxy_hosts_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.rate_limits
    ADD CONSTRAINT rate_limits_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.rate_limits
    ADD CONSTRAINT rate_limits_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.redirect_hosts
    ADD CONSTRAINT redirect_hosts_pkey PRIMARY KEY (id);
-- Note: schema_migrations PRIMARY KEY is created by migration.go
ALTER TABLE ONLY public.security_headers
    ADD CONSTRAINT security_headers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.security_headers
    ADD CONSTRAINT security_headers_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (key);
ALTER TABLE ONLY public.stats_hourly_p2025_12
    ADD CONSTRAINT stats_hourly_p2025_12_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.stats_hourly_p2026_01
    ADD CONSTRAINT stats_hourly_p2026_01_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.stats_hourly_p2026_02
    ADD CONSTRAINT stats_hourly_p2026_02_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.stats_hourly_p2026_03
    ADD CONSTRAINT stats_hourly_p2026_03_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.stats_hourly_p_default
    ADD CONSTRAINT stats_hourly_p_default_pkey PRIMARY KEY (id, hour_bucket);
ALTER TABLE ONLY public.system_health
    ADD CONSTRAINT system_health_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.system_logs
    ADD CONSTRAINT system_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.system_settings
    ADD CONSTRAINT system_settings_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.upstream_servers
    ADD CONSTRAINT upstream_servers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.upstreams
    ADD CONSTRAINT upstreams_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.upstreams
    ADD CONSTRAINT upstreams_proxy_host_id_key UNIQUE (proxy_host_id);
ALTER TABLE ONLY public.uri_blocks
    ADD CONSTRAINT uri_blocks_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_email_key UNIQUE (email);
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX IF NOT EXISTS roles_name_key ON public.roles (lower((name)::text));
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission);
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;
-- RESTRICT, not SET NULL: a role that is still assigned must not be deletable,
-- because a user silently losing every permission is worse than a blocked delete.
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE RESTRICT;
-- SSO (#227). Keys and FKs live here, not inline, because a fresh install runs
-- this file top to bottom and users/roles are created before these tables.
ALTER TABLE ONLY public.sso_providers
    ADD CONSTRAINT sso_providers_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX IF NOT EXISTS sso_providers_slug_key ON public.sso_providers (lower((slug)::text));
-- RESTRICT mirrors users_role_id_fkey: a role still named as a provisioning
-- target must not vanish underneath the provider.
ALTER TABLE ONLY public.sso_providers
    ADD CONSTRAINT sso_providers_default_role_id_fkey FOREIGN KEY (default_role_id) REFERENCES public.roles(id) ON DELETE RESTRICT;
ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_pkey PRIMARY KEY (provider_id, subject);
ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.sso_providers(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;
-- One identity per user per provider, so a second IdP account cannot quietly
-- attach itself to an account that already has one.
CREATE UNIQUE INDEX IF NOT EXISTS user_identities_user_provider_key ON public.user_identities (user_id, provider_id);
ALTER TABLE ONLY public.sso_login_states
    ADD CONSTRAINT sso_login_states_pkey PRIMARY KEY (state);
ALTER TABLE ONLY public.sso_login_states
    ADD CONSTRAINT sso_login_states_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.sso_providers(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS sso_login_states_expires_at_idx ON public.sso_login_states (expires_at);
-- Notifications (#221). Keys and the FK live here, not inline: 001_init.sql is
-- pg_dump-style and an inline REFERENCES fails on a fresh install (#154).
ALTER TABLE ONLY public.notification_channels
    ADD CONSTRAINT notification_channels_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX IF NOT EXISTS notification_channels_name_key ON public.notification_channels (lower((name)::text));
ALTER TABLE ONLY public.notification_state
    ADD CONSTRAINT notification_state_pkey PRIMARY KEY (event_key, subject);
ALTER TABLE ONLY public.notification_outbox
    ADD CONSTRAINT notification_outbox_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.notification_outbox
    ADD CONSTRAINT notification_outbox_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.notification_channels(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS notification_outbox_due_idx ON public.notification_outbox (status, next_attempt_at);
ALTER TABLE ONLY public.waf_policy_history
    ADD CONSTRAINT waf_policy_history_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.waf_rule_change_events
    ADD CONSTRAINT waf_rule_change_events_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.waf_rule_exclusions
    ADD CONSTRAINT waf_rule_exclusions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.waf_rule_exclusions
    ADD CONSTRAINT waf_rule_exclusions_scope_key UNIQUE (proxy_host_id, rule_id, scope_type, scope_value);
ALTER TABLE ONLY public.waf_rule_snapshot_details
    ADD CONSTRAINT waf_rule_snapshot_details_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.waf_rule_snapshots
    ADD CONSTRAINT waf_rule_snapshots_pkey PRIMARY KEY (id);
CREATE INDEX IF NOT EXISTS idx_access_list_items_hostname ON public.access_list_items USING btree (hostname) WHERE (hostname IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_access_list_items_list_id ON public.access_list_items USING btree (access_list_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_access_list_auth_users_list_username ON public.access_list_auth_users USING btree (access_list_id, username);
CREATE INDEX IF NOT EXISTS idx_api_token_usage_created_at ON public.api_token_usage USING btree (created_at);
CREATE INDEX IF NOT EXISTS idx_api_token_usage_token_id ON public.api_token_usage USING btree (token_id);
CREATE INDEX IF NOT EXISTS idx_api_tokens_is_active ON public.api_tokens USING btree (is_active) WHERE (is_active = true);
CREATE INDEX IF NOT EXISTS idx_api_tokens_token_hash ON public.api_tokens USING btree (token_hash);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user_id ON public.api_tokens USING btree (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON public.audit_logs USING btree (action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON public.audit_logs USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource_type ON public.audit_logs USING btree (resource_type);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created ON public.audit_logs USING btree (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON public.audit_logs USING btree (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at ON public.auth_sessions USING btree (expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_token_hash ON public.auth_sessions USING btree (token_hash);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON public.auth_sessions USING btree (user_id);
CREATE INDEX IF NOT EXISTS idx_backups_created ON public.backups USING btree (created_at);
CREATE INDEX IF NOT EXISTS idx_banned_ips_auto ON public.banned_ips USING btree (is_auto_banned, expires_at);
CREATE INDEX IF NOT EXISTS idx_banned_ips_expires ON public.banned_ips USING btree (expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_banned_ips_ip_global_unique ON public.banned_ips USING btree (ip_address) WHERE (proxy_host_id IS NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_banned_ips_ip_host_unique ON public.banned_ips USING btree (ip_address, proxy_host_id) WHERE (proxy_host_id IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_banned_ips_lookup ON public.banned_ips USING btree (ip_address, expires_at, is_permanent);
CREATE INDEX IF NOT EXISTS idx_banned_ips_proxy_host ON public.banned_ips USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_certificates_auto_renew ON public.certificates USING btree (auto_renew) WHERE (auto_renew = true);
CREATE INDEX IF NOT EXISTS idx_certificates_domain_names ON public.certificates USING gin (domain_names);
CREATE INDEX IF NOT EXISTS idx_certificates_expires_at ON public.certificates USING btree (expires_at);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON public.certificates USING btree (status);
CREATE INDEX IF NOT EXISTS idx_certificate_history_certificate_id ON public.certificate_history USING btree (certificate_id);
CREATE INDEX IF NOT EXISTS idx_certificate_history_created_at ON public.certificate_history USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_certificate_history_action ON public.certificate_history USING btree (action);
CREATE INDEX IF NOT EXISTS idx_challenge_logs_created ON public.challenge_logs USING btree (created_at);
CREATE INDEX IF NOT EXISTS idx_challenge_logs_ip ON public.challenge_logs USING btree (client_ip);
CREATE INDEX IF NOT EXISTS idx_challenge_logs_proxy_host ON public.challenge_logs USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_challenge_tokens_expires ON public.challenge_tokens USING btree (expires_at);
CREATE INDEX IF NOT EXISTS idx_challenge_tokens_hash ON public.challenge_tokens USING btree (token_hash);
CREATE INDEX IF NOT EXISTS idx_challenge_tokens_ip ON public.challenge_tokens USING btree (client_ip);
CREATE INDEX IF NOT EXISTS idx_challenge_tokens_proxy_host ON public.challenge_tokens USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_cloud_providers_enabled ON public.cloud_providers USING btree (enabled);
CREATE INDEX IF NOT EXISTS idx_cloud_providers_region ON public.cloud_providers USING btree (region);
CREATE INDEX IF NOT EXISTS idx_cloud_providers_slug ON public.cloud_providers USING btree (slug);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_providers_default ON public.dns_providers USING btree (is_default) WHERE (is_default = true);
CREATE INDEX IF NOT EXISTS idx_exploit_rules_category ON public.exploit_block_rules USING btree (category);
CREATE INDEX IF NOT EXISTS idx_exploit_rules_enabled ON public.exploit_block_rules USING btree (enabled);
CREATE INDEX IF NOT EXISTS idx_geo_restrictions_blocked_cloud ON public.geo_restrictions USING gin (blocked_cloud_providers);
CREATE INDEX IF NOT EXISTS idx_geo_restrictions_proxy_host ON public.geo_restrictions USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_geoip_update_history_created_at ON public.geoip_update_history USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_geoip_update_history_status ON public.geoip_update_history USING btree (status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_uri_blocks_singleton ON public.global_uri_blocks USING btree ((true));
CREATE INDEX IF NOT EXISTS idx_global_waf_policy_history_created_at ON public.global_waf_policy_history USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_global_waf_policy_history_rule_id ON public.global_waf_policy_history USING btree (rule_id);
CREATE INDEX IF NOT EXISTS idx_global_waf_rule_exclusions_rule_id ON public.global_waf_rule_exclusions USING btree (rule_id);
CREATE INDEX IF NOT EXISTS idx_host_exploit_exclusions_host ON public.host_exploit_rule_exclusions USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_host_exploit_exclusions_rule ON public.host_exploit_rule_exclusions USING btree (rule_id);
-- Rename legacy uq_* to idx_*_unique to match project convention (v2.13.2)
ALTER INDEX IF EXISTS uq_global_exploit_rule_exclusions_rule_uri
    RENAME TO idx_global_exploit_exclusions_rule_uri_unique;
ALTER INDEX IF EXISTS uq_host_exploit_rule_exclusions_host_rule_uri
    RENAME TO idx_host_exploit_exclusions_host_rule_uri_unique;
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_exploit_exclusions_rule_uri_unique
    ON public.global_exploit_rule_exclusions (rule_id, COALESCE(uri_pattern, ''));
CREATE UNIQUE INDEX IF NOT EXISTS idx_host_exploit_exclusions_host_rule_uri_unique
    ON public.host_exploit_rule_exclusions (proxy_host_id, rule_id, COALESCE(uri_pattern, ''));
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_created_at ON public.ip_ban_history USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_event_type ON public.ip_ban_history USING btree (event_type);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_ip ON public.ip_ban_history USING btree (ip_address);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_ip_created ON public.ip_ban_history USING btree (ip_address, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_proxy_host ON public.ip_ban_history USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_source ON public.ip_ban_history USING btree (source);
CREATE INDEX IF NOT EXISTS idx_ip_ban_history_user ON public.ip_ban_history USING btree (user_id);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON public.login_attempts USING btree (ip_address, attempted_at);
CREATE INDEX IF NOT EXISTS idx_logs_access_timestamp ON public.logs USING btree ("timestamp" DESC) WHERE (log_type = 'access'::public.log_type);
CREATE INDEX IF NOT EXISTS idx_logs_block_reason ON public.logs USING btree (block_reason) WHERE (block_reason <> 'none'::public.block_reason);
CREATE INDEX IF NOT EXISTS idx_logs_block_reason_created ON public.logs USING btree (block_reason, created_at DESC) WHERE ((block_reason IS NOT NULL) AND (block_reason <> 'none'::public.block_reason));
CREATE INDEX IF NOT EXISTS idx_logs_bot_filter ON public.logs USING btree (block_reason, bot_category, "timestamp" DESC) WHERE (block_reason = 'bot_filter'::public.block_reason);
CREATE INDEX IF NOT EXISTS idx_logs_client_ip ON public.logs USING btree (client_ip);
CREATE INDEX IF NOT EXISTS idx_logs_created_at_desc ON public.logs USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_created_host ON public.logs USING btree (created_at DESC, host) WHERE (host IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_created_ip ON public.logs USING btree (created_at DESC, client_ip) WHERE (client_ip IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_created_status ON public.logs USING btree (created_at DESC, status_code) WHERE (status_code IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_created_type ON public.logs USING btree (created_at DESC, log_type);
CREATE INDEX IF NOT EXISTS idx_logs_exploit_rule ON public.logs USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS idx_logs_geo_asn ON public.logs USING btree (geo_asn);
CREATE INDEX IF NOT EXISTS idx_logs_geo_country ON public.logs USING btree (geo_country_code, created_at DESC) WHERE (geo_country_code IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_geo_country_code ON public.logs USING btree (geo_country_code);
CREATE INDEX IF NOT EXISTS idx_logs_geo_timestamp ON public.logs USING btree ("timestamp" DESC, geo_country_code) WHERE ((log_type = 'access'::public.log_type) AND (geo_country_code IS NOT NULL));
CREATE INDEX IF NOT EXISTS idx_logs_host ON public.logs USING btree (host);
CREATE INDEX IF NOT EXISTS idx_logs_host_timestamp ON public.logs USING btree (host, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_logs_host_trgm ON public.logs USING gin (host public.gin_trgm_ops) WHERE (host IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_log_type ON public.logs USING btree (log_type);
CREATE INDEX IF NOT EXISTS idx_logs_modsec_created ON public.logs USING btree (created_at DESC) WHERE (log_type = 'modsec'::public.log_type);
CREATE INDEX IF NOT EXISTS idx_logs_part_host ON ONLY public.logs_partitioned USING btree (host);
CREATE INDEX IF NOT EXISTS idx_logs_part_log_type ON ONLY public.logs_partitioned USING btree (log_type);
CREATE INDEX IF NOT EXISTS idx_logs_part_timestamp ON ONLY public.logs_partitioned USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_logs_part_type_timestamp ON ONLY public.logs_partitioned USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_logs_partitioned_exploit_rule ON ONLY public.logs_partitioned USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS idx_logs_part_block_reason_ts ON ONLY public.logs_partitioned USING btree (block_reason, "timestamp" DESC) WHERE (block_reason != 'none');
CREATE INDEX IF NOT EXISTS idx_logs_part_client_ip ON ONLY public.logs_partitioned USING btree (client_ip);
CREATE INDEX IF NOT EXISTS idx_logs_part_created_at ON ONLY public.logs_partitioned USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_part_status_code ON ONLY public.logs_partitioned USING btree (status_code) WHERE (status_code IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_part_host_ts ON ONLY public.logs_partitioned USING btree (host, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_logs_part_status_ts ON ONLY public.logs_partitioned USING btree (status_code, "timestamp" DESC) WHERE (status_code IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_part_proxy_host_ts ON ONLY public.logs_partitioned USING btree (proxy_host_id, "timestamp" DESC) WHERE (proxy_host_id IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_part_geo_ts ON ONLY public.logs_partitioned USING btree (geo_country_code, "timestamp" DESC) WHERE (geo_country_code IS NOT NULL AND (geo_country_code)::text <> ''::text);
CREATE INDEX IF NOT EXISTS idx_logs_part_type_created ON ONLY public.logs_partitioned USING btree (log_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_proxy_host_id ON public.logs USING btree (proxy_host_id) WHERE (proxy_host_id IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_request_uri_trgm ON public.logs USING gin (request_uri public.gin_trgm_ops) WHERE (request_uri IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_rule_id ON public.logs USING btree (rule_id) WHERE (rule_id IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_severity ON public.logs USING btree (severity) WHERE (severity IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_status_code ON public.logs USING btree (status_code) WHERE (status_code IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON public.logs USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_logs_type_timestamp ON public.logs USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_proxy_hosts_created_at ON public.proxy_hosts USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_proxy_hosts_domain_names ON public.proxy_hosts USING gin (domain_names);
CREATE INDEX IF NOT EXISTS idx_proxy_hosts_enabled ON public.proxy_hosts USING btree (enabled);
CREATE INDEX IF NOT EXISTS idx_proxy_hosts_tags ON public.proxy_hosts USING gin (tags);
CREATE INDEX IF NOT EXISTS idx_redirect_hosts_domains ON public.redirect_hosts USING gin (domain_names);
CREATE INDEX IF NOT EXISTS idx_stats_daily_bucket ON public.dashboard_stats_daily USING btree (day_bucket);
CREATE INDEX IF NOT EXISTS idx_stats_daily_host_bucket ON public.dashboard_stats_daily USING btree (proxy_host_id, day_bucket);
CREATE INDEX IF NOT EXISTS idx_stats_hourly_bucket ON public.dashboard_stats_hourly USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS idx_stats_hourly_host_bucket ON public.dashboard_stats_hourly USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS idx_stats_hourly_part_bucket ON ONLY public.dashboard_stats_hourly_partitioned USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS idx_stats_hourly_part_host ON ONLY public.dashboard_stats_hourly_partitioned USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS idx_system_health_recorded ON public.system_health USING btree (recorded_at);
CREATE INDEX IF NOT EXISTS idx_system_logs_container ON public.system_logs USING btree (container_name, created_at DESC) WHERE (container_name IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_system_logs_created ON public.system_logs USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_logs_level ON public.system_logs USING btree (level);
CREATE INDEX IF NOT EXISTS idx_system_logs_source ON public.system_logs USING btree (source);
CREATE INDEX IF NOT EXISTS idx_system_logs_source_created ON public.system_logs USING btree (source, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_logs_source_level_created ON public.system_logs USING btree (source, level, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_settings_updated ON public.system_settings USING btree (updated_at);
CREATE INDEX IF NOT EXISTS idx_upstream_servers_upstream ON public.upstream_servers USING btree (upstream_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_uri_blocks_proxy_host ON public.uri_blocks USING btree (proxy_host_id);
-- Stream listener uniqueness: prevents two enabled stream hosts from binding
-- the same (host, port, protocol) combination. Service-layer check still runs
-- first, but this guards against TOCTOU under concurrent creates and against
-- direct DB writes that bypass the API.
CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_hosts_stream_listener_unique
    ON public.proxy_hosts (stream_listen_host, stream_listen_port, stream_protocol)
    WHERE proxy_type = 'stream' AND enabled = true AND stream_listen_port > 0;
CREATE INDEX IF NOT EXISTS idx_users_totp_enabled ON public.users USING btree (totp_enabled) WHERE (totp_enabled = true);
-- SSO links an identity to an account by comparing lower(email), while
-- users_email_key is case-sensitive — so two accounts differing only in case
-- could both exist and the link would pick one of them arbitrarily. That is an
-- account-takeover shape, not a tidiness issue. (#240)
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON public.users USING btree (lower((email)::text));
CREATE INDEX IF NOT EXISTS idx_waf_policy_history_proxy_host ON public.waf_policy_history USING btree (proxy_host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_policy_history_rule ON public.waf_policy_history USING btree (rule_id);
CREATE INDEX IF NOT EXISTS idx_waf_rule_changes_proxy_host ON public.waf_rule_change_events USING btree (proxy_host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_rule_changes_rule ON public.waf_rule_change_events USING btree (rule_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_rule_exclusions_proxy_host ON public.waf_rule_exclusions USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_waf_rule_exclusions_rule_id ON public.waf_rule_exclusions USING btree (rule_id);
CREATE INDEX IF NOT EXISTS idx_waf_snapshot_details_snapshot ON public.waf_rule_snapshot_details USING btree (snapshot_id);
CREATE INDEX IF NOT EXISTS idx_waf_snapshots_created_at ON public.waf_rule_snapshots USING btree (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_snapshots_proxy_host_version ON public.waf_rule_snapshots USING btree (proxy_host_id, version_number DESC);
CREATE INDEX IF NOT EXISTS logs_p2025_12_exploit_rule_idx ON public.logs_p2025_12 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2025_12_host_idx ON public.logs_p2025_12 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2025_12_log_type_idx ON public.logs_p2025_12 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2025_12_log_type_timestamp_idx ON public.logs_p2025_12 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2025_12_timestamp_idx ON public.logs_p2025_12 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_01_exploit_rule_idx ON public.logs_p2026_01 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_01_host_idx ON public.logs_p2026_01 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_01_log_type_idx ON public.logs_p2026_01 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_01_log_type_timestamp_idx ON public.logs_p2026_01 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_01_timestamp_idx ON public.logs_p2026_01 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_02_exploit_rule_idx ON public.logs_p2026_02 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_02_host_idx ON public.logs_p2026_02 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_02_log_type_idx ON public.logs_p2026_02 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_02_log_type_timestamp_idx ON public.logs_p2026_02 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_02_timestamp_idx ON public.logs_p2026_02 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_03_exploit_rule_idx ON public.logs_p2026_03 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_03_host_idx ON public.logs_p2026_03 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_03_log_type_idx ON public.logs_p2026_03 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_03_log_type_timestamp_idx ON public.logs_p2026_03 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_03_timestamp_idx ON public.logs_p2026_03 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_04_exploit_rule_idx ON public.logs_p2026_04 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_04_host_idx ON public.logs_p2026_04 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_04_log_type_idx ON public.logs_p2026_04 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_04_log_type_timestamp_idx ON public.logs_p2026_04 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_04_timestamp_idx ON public.logs_p2026_04 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_05_exploit_rule_idx ON public.logs_p2026_05 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_05_host_idx ON public.logs_p2026_05 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_05_log_type_idx ON public.logs_p2026_05 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_05_log_type_timestamp_idx ON public.logs_p2026_05 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_05_timestamp_idx ON public.logs_p2026_05 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_06_exploit_rule_idx ON public.logs_p2026_06 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_06_host_idx ON public.logs_p2026_06 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_06_log_type_idx ON public.logs_p2026_06 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_06_log_type_timestamp_idx ON public.logs_p2026_06 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_06_timestamp_idx ON public.logs_p2026_06 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_07_exploit_rule_idx ON public.logs_p2026_07 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_07_host_idx ON public.logs_p2026_07 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_07_log_type_idx ON public.logs_p2026_07 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_07_log_type_timestamp_idx ON public.logs_p2026_07 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_07_timestamp_idx ON public.logs_p2026_07 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_08_exploit_rule_idx ON public.logs_p2026_08 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_08_host_idx ON public.logs_p2026_08 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_08_log_type_idx ON public.logs_p2026_08 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_08_log_type_timestamp_idx ON public.logs_p2026_08 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_08_timestamp_idx ON public.logs_p2026_08 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_09_exploit_rule_idx ON public.logs_p2026_09 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_09_host_idx ON public.logs_p2026_09 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_09_log_type_idx ON public.logs_p2026_09 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_09_log_type_timestamp_idx ON public.logs_p2026_09 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_09_timestamp_idx ON public.logs_p2026_09 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_10_exploit_rule_idx ON public.logs_p2026_10 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_10_host_idx ON public.logs_p2026_10 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_10_log_type_idx ON public.logs_p2026_10 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_10_log_type_timestamp_idx ON public.logs_p2026_10 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_10_timestamp_idx ON public.logs_p2026_10 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_11_exploit_rule_idx ON public.logs_p2026_11 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_11_host_idx ON public.logs_p2026_11 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_11_log_type_idx ON public.logs_p2026_11 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_11_log_type_timestamp_idx ON public.logs_p2026_11 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_11_timestamp_idx ON public.logs_p2026_11 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_12_exploit_rule_idx ON public.logs_p2026_12 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2026_12_host_idx ON public.logs_p2026_12 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2026_12_log_type_idx ON public.logs_p2026_12 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2026_12_log_type_timestamp_idx ON public.logs_p2026_12 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2026_12_timestamp_idx ON public.logs_p2026_12 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_01_exploit_rule_idx ON public.logs_p2027_01 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_01_host_idx ON public.logs_p2027_01 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_01_log_type_idx ON public.logs_p2027_01 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_01_log_type_timestamp_idx ON public.logs_p2027_01 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_01_timestamp_idx ON public.logs_p2027_01 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_02_exploit_rule_idx ON public.logs_p2027_02 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_02_host_idx ON public.logs_p2027_02 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_02_log_type_idx ON public.logs_p2027_02 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_02_log_type_timestamp_idx ON public.logs_p2027_02 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_02_timestamp_idx ON public.logs_p2027_02 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_03_exploit_rule_idx ON public.logs_p2027_03 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_03_host_idx ON public.logs_p2027_03 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_03_log_type_idx ON public.logs_p2027_03 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_03_log_type_timestamp_idx ON public.logs_p2027_03 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_03_timestamp_idx ON public.logs_p2027_03 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_04_exploit_rule_idx ON public.logs_p2027_04 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_04_host_idx ON public.logs_p2027_04 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_04_log_type_idx ON public.logs_p2027_04 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_04_log_type_timestamp_idx ON public.logs_p2027_04 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_04_timestamp_idx ON public.logs_p2027_04 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_05_exploit_rule_idx ON public.logs_p2027_05 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_05_host_idx ON public.logs_p2027_05 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_05_log_type_idx ON public.logs_p2027_05 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_05_log_type_timestamp_idx ON public.logs_p2027_05 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_05_timestamp_idx ON public.logs_p2027_05 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_06_exploit_rule_idx ON public.logs_p2027_06 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_06_host_idx ON public.logs_p2027_06 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_06_log_type_idx ON public.logs_p2027_06 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_06_log_type_timestamp_idx ON public.logs_p2027_06 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_06_timestamp_idx ON public.logs_p2027_06 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_07_exploit_rule_idx ON public.logs_p2027_07 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_07_host_idx ON public.logs_p2027_07 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_07_log_type_idx ON public.logs_p2027_07 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_07_log_type_timestamp_idx ON public.logs_p2027_07 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_07_timestamp_idx ON public.logs_p2027_07 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_08_exploit_rule_idx ON public.logs_p2027_08 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_08_host_idx ON public.logs_p2027_08 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_08_log_type_idx ON public.logs_p2027_08 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_08_log_type_timestamp_idx ON public.logs_p2027_08 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_08_timestamp_idx ON public.logs_p2027_08 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_09_exploit_rule_idx ON public.logs_p2027_09 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_09_host_idx ON public.logs_p2027_09 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_09_log_type_idx ON public.logs_p2027_09 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_09_log_type_timestamp_idx ON public.logs_p2027_09 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_09_timestamp_idx ON public.logs_p2027_09 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_10_exploit_rule_idx ON public.logs_p2027_10 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_10_host_idx ON public.logs_p2027_10 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_10_log_type_idx ON public.logs_p2027_10 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_10_log_type_timestamp_idx ON public.logs_p2027_10 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_10_timestamp_idx ON public.logs_p2027_10 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_11_exploit_rule_idx ON public.logs_p2027_11 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_11_host_idx ON public.logs_p2027_11 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_11_log_type_idx ON public.logs_p2027_11 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_11_log_type_timestamp_idx ON public.logs_p2027_11 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_11_timestamp_idx ON public.logs_p2027_11 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_12_exploit_rule_idx ON public.logs_p2027_12 USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p2027_12_host_idx ON public.logs_p2027_12 USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p2027_12_log_type_idx ON public.logs_p2027_12 USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p2027_12_log_type_timestamp_idx ON public.logs_p2027_12 USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p2027_12_timestamp_idx ON public.logs_p2027_12 USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p_default_exploit_rule_idx ON public.logs_p_default USING btree (exploit_rule) WHERE ((exploit_rule IS NOT NULL) AND ((exploit_rule)::text <> '-'::text));
CREATE INDEX IF NOT EXISTS logs_p_default_host_idx ON public.logs_p_default USING btree (host);
CREATE INDEX IF NOT EXISTS logs_p_default_log_type_idx ON public.logs_p_default USING btree (log_type);
CREATE INDEX IF NOT EXISTS logs_p_default_log_type_timestamp_idx ON public.logs_p_default USING btree (log_type, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS logs_p_default_timestamp_idx ON public.logs_p_default USING btree ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS stats_hourly_p2025_12_hour_bucket_idx ON public.stats_hourly_p2025_12 USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2025_12_proxy_host_id_hour_bucket_idx ON public.stats_hourly_p2025_12 USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_01_hour_bucket_idx ON public.stats_hourly_p2026_01 USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_01_proxy_host_id_hour_bucket_idx ON public.stats_hourly_p2026_01 USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_02_hour_bucket_idx ON public.stats_hourly_p2026_02 USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_02_proxy_host_id_hour_bucket_idx ON public.stats_hourly_p2026_02 USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_03_hour_bucket_idx ON public.stats_hourly_p2026_03 USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p2026_03_proxy_host_id_hour_bucket_idx ON public.stats_hourly_p2026_03 USING btree (proxy_host_id, hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p_default_hour_bucket_idx ON public.stats_hourly_p_default USING btree (hour_bucket);
CREATE INDEX IF NOT EXISTS stats_hourly_p_default_proxy_host_id_hour_bucket_idx ON public.stats_hourly_p_default USING btree (proxy_host_id, hour_bucket);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_key ON public.users USING btree (username);
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2025_12_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2025_12_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2025_12_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2025_12_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2025_12_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2025_12_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_01_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_01_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_01_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_01_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_01_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_01_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_02_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_02_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_02_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_02_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_02_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_02_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_03_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_03_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_03_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_03_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_03_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_03_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_04_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_04_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_04_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_04_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_04_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_04_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_05_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_05_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_05_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_05_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_05_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_05_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_06_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_06_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_06_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_06_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_06_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_06_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_07_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_07_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_07_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_07_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_07_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_07_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_08_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_08_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_08_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_08_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_08_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_08_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_09_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_09_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_09_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_09_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_09_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_09_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_10_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_10_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_10_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_10_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_10_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_10_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_11_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_11_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_11_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_11_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_11_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_11_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2026_12_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2026_12_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2026_12_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2026_12_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2026_12_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2026_12_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_01_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_01_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_01_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_01_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_01_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_01_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_02_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_02_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_02_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_02_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_02_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_02_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_03_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_03_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_03_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_03_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_03_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_03_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_04_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_04_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_04_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_04_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_04_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_04_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_05_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_05_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_05_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_05_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_05_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_05_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_06_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_06_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_06_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_06_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_06_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_06_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_07_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_07_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_07_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_07_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_07_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_07_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_08_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_08_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_08_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_08_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_08_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_08_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_09_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_09_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_09_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_09_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_09_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_09_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_10_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_10_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_10_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_10_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_10_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_10_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_11_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_11_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_11_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_11_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_11_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_11_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p2027_12_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p2027_12_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p2027_12_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p2027_12_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p2027_12_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p2027_12_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_partitioned_exploit_rule ATTACH PARTITION public.logs_p_default_exploit_rule_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_host ATTACH PARTITION public.logs_p_default_host_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_log_type ATTACH PARTITION public.logs_p_default_log_type_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_type_timestamp ATTACH PARTITION public.logs_p_default_log_type_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.logs_partitioned_pkey ATTACH PARTITION public.logs_p_default_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_logs_part_timestamp ATTACH PARTITION public.logs_p_default_timestamp_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_bucket ATTACH PARTITION public.stats_hourly_p2025_12_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.dashboard_stats_hourly_partitioned_pkey ATTACH PARTITION public.stats_hourly_p2025_12_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_host ATTACH PARTITION public.stats_hourly_p2025_12_proxy_host_id_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_bucket ATTACH PARTITION public.stats_hourly_p2026_01_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.dashboard_stats_hourly_partitioned_pkey ATTACH PARTITION public.stats_hourly_p2026_01_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_host ATTACH PARTITION public.stats_hourly_p2026_01_proxy_host_id_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_bucket ATTACH PARTITION public.stats_hourly_p2026_02_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.dashboard_stats_hourly_partitioned_pkey ATTACH PARTITION public.stats_hourly_p2026_02_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_host ATTACH PARTITION public.stats_hourly_p2026_02_proxy_host_id_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_bucket ATTACH PARTITION public.stats_hourly_p2026_03_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.dashboard_stats_hourly_partitioned_pkey ATTACH PARTITION public.stats_hourly_p2026_03_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_host ATTACH PARTITION public.stats_hourly_p2026_03_proxy_host_id_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_bucket ATTACH PARTITION public.stats_hourly_p_default_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.dashboard_stats_hourly_partitioned_pkey ATTACH PARTITION public.stats_hourly_p_default_pkey; EXCEPTION WHEN OTHERS THEN NULL; END $$;
DO $$ BEGIN ALTER INDEX public.idx_stats_hourly_part_host ATTACH PARTITION public.stats_hourly_p_default_proxy_host_id_hour_bucket_idx; EXCEPTION WHEN OTHERS THEN NULL; END $$;
CREATE TRIGGER trigger_api_tokens_updated_at BEFORE UPDATE ON public.api_tokens FOR EACH ROW EXECUTE FUNCTION public.update_api_tokens_updated_at();
CREATE TRIGGER trigger_challenge_configs_updated_at BEFORE UPDATE ON public.challenge_configs FOR EACH ROW EXECUTE FUNCTION public.update_challenge_configs_updated_at();
CREATE TRIGGER trigger_cloud_providers_updated_at BEFORE UPDATE ON public.cloud_providers FOR EACH ROW EXECUTE FUNCTION public.update_cloud_providers_updated_at();
CREATE TRIGGER update_certificates_updated_at BEFORE UPDATE ON public.certificates FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
CREATE TRIGGER update_dns_providers_updated_at BEFORE UPDATE ON public.dns_providers FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
CREATE TRIGGER update_global_uri_blocks_updated_at BEFORE UPDATE ON public.global_uri_blocks FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
CREATE TRIGGER update_log_settings_updated_at BEFORE UPDATE ON public.log_settings FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
CREATE TRIGGER update_proxy_hosts_updated_at BEFORE UPDATE ON public.proxy_hosts FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
CREATE TRIGGER update_uri_blocks_updated_at BEFORE UPDATE ON public.uri_blocks FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();
ALTER TABLE ONLY public.access_list_items
    ADD CONSTRAINT access_list_items_access_list_id_fkey FOREIGN KEY (access_list_id) REFERENCES public.access_lists(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.access_list_auth_users
    ADD CONSTRAINT access_list_auth_users_access_list_id_fkey FOREIGN KEY (access_list_id) REFERENCES public.access_lists(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.api_token_usage
    ADD CONSTRAINT api_token_usage_token_id_fkey FOREIGN KEY (token_id) REFERENCES public.api_tokens(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.banned_ips
    ADD CONSTRAINT banned_ips_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.bot_filters
    ADD CONSTRAINT bot_filters_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.certificates
    ADD CONSTRAINT certificates_dns_provider_id_fkey FOREIGN KEY (dns_provider_id) REFERENCES public.dns_providers(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.ddns_records
    ADD CONSTRAINT ddns_records_dns_provider_id_fkey FOREIGN KEY (dns_provider_id) REFERENCES public.dns_providers(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.ddns_records
    ADD CONSTRAINT ddns_records_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.certificate_history
    ADD CONSTRAINT certificate_history_certificate_id_fkey FOREIGN KEY (certificate_id) REFERENCES public.certificates(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.challenge_configs
    ADD CONSTRAINT challenge_configs_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.challenge_logs
    ADD CONSTRAINT challenge_logs_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.challenge_tokens
    ADD CONSTRAINT challenge_tokens_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.dashboard_stats_daily
    ADD CONSTRAINT dashboard_stats_daily_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.dashboard_stats_hourly
    ADD CONSTRAINT dashboard_stats_hourly_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.fail2ban_configs
    ADD CONSTRAINT fail2ban_configs_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.geo_restrictions
    ADD CONSTRAINT geo_restrictions_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.global_exploit_rule_exclusions
    ADD CONSTRAINT global_exploit_rule_exclusions_rule_id_fkey FOREIGN KEY (rule_id) REFERENCES public.exploit_block_rules(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.host_exploit_rule_exclusions
    ADD CONSTRAINT host_exploit_rule_exclusions_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.host_exploit_rule_exclusions
    ADD CONSTRAINT host_exploit_rule_exclusions_rule_id_fkey FOREIGN KEY (rule_id) REFERENCES public.exploit_block_rules(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.ip_ban_history
    ADD CONSTRAINT ip_ban_history_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.ip_ban_history
    ADD CONSTRAINT ip_ban_history_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.logs
    ADD CONSTRAINT logs_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.proxy_hosts
    ADD CONSTRAINT proxy_hosts_certificate_id_fkey FOREIGN KEY (certificate_id) REFERENCES public.certificates(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.proxy_hosts
    ADD CONSTRAINT proxy_hosts_ddns_provider_id_fkey FOREIGN KEY (ddns_provider_id) REFERENCES public.dns_providers(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.proxy_hosts
    ADD CONSTRAINT proxy_hosts_auth_provider_id_fkey FOREIGN KEY (auth_provider_id) REFERENCES public.auth_providers(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.proxy_host_log_rules
    ADD CONSTRAINT proxy_host_log_rules_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.proxy_host_monitor
    ADD CONSTRAINT proxy_host_monitor_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.proxy_host_maintenance
    ADD CONSTRAINT proxy_host_maintenance_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.rate_limits
    ADD CONSTRAINT rate_limits_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.redirect_hosts
    ADD CONSTRAINT redirect_hosts_certificate_id_fkey FOREIGN KEY (certificate_id) REFERENCES public.certificates(id) ON DELETE SET NULL;
ALTER TABLE ONLY public.security_headers
    ADD CONSTRAINT security_headers_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.upstream_servers
    ADD CONSTRAINT upstream_servers_upstream_id_fkey FOREIGN KEY (upstream_id) REFERENCES public.upstreams(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.upstreams
    ADD CONSTRAINT upstreams_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.uri_blocks
    ADD CONSTRAINT uri_blocks_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.waf_policy_history
    ADD CONSTRAINT waf_policy_history_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.waf_rule_change_events
    ADD CONSTRAINT waf_rule_change_events_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.waf_rule_exclusions
    ADD CONSTRAINT waf_rule_exclusions_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.waf_rule_snapshot_details
    ADD CONSTRAINT waf_rule_snapshot_details_snapshot_id_fkey FOREIGN KEY (snapshot_id) REFERENCES public.waf_rule_snapshots(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.waf_rule_snapshots
    ADD CONSTRAINT waf_rule_snapshots_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE;

-- Default data

-- Default admin user (password: admin)
INSERT INTO public.users (id, email, username, password_hash, role, is_initial_setup, language, font_family)
VALUES ('00000000-0000-0000-0000-000000000001', 'admin@localhost', 'admin', '$2a$10$kM9Su6aXZc8u3FHRvOsGAOwXVYL4WxVeYDcvlsFlU.S8GGWUwNWku', 'admin', true, 'ko', 'system')
ON CONFLICT (id) DO NOTHING;

-- Built-in roles (#222). Names are stable slugs; the UI renders them through
-- i18n so they are never user-visible strings. The administrator role carries
-- is_superuser instead of a permission list, so areas added in a later release
-- are covered automatically rather than leaving existing admins short.
INSERT INTO public.roles (id, name, description, is_superuser, is_builtin) VALUES
    ('00000000-0000-0000-0000-0000000000a1', 'builtin.administrator', 'Full access to every area', true,  true),
    ('00000000-0000-0000-0000-0000000000a2', 'builtin.operator',      'Day-to-day operation without settings or account administration', false, true),
    ('00000000-0000-0000-0000-0000000000a3', 'builtin.viewer',        'Read-only across the operational areas', false, true)
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission) VALUES
    ('00000000-0000-0000-0000-0000000000a2', 'dashboard:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'proxy:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'proxy:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'redirect:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'redirect:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'waf:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'waf:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'access:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'access:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'authprovider:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'authprovider:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'certificate:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'certificate:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'ddns:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'ddns:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'dnsprovider:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'dnsprovider:write'),
    ('00000000-0000-0000-0000-0000000000a2', 'logs:read'),
    ('00000000-0000-0000-0000-0000000000a2', 'backup:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'dashboard:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'proxy:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'redirect:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'waf:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'access:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'authprovider:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'certificate:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'ddns:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'dnsprovider:read'),
    ('00000000-0000-0000-0000-0000000000a3', 'logs:read')
ON CONFLICT (role_id, permission) DO NOTHING;

-- Every pre-RBAC account was an unrestricted administrator, so keep it that way.
UPDATE public.users SET role_id = '00000000-0000-0000-0000-0000000000a1' WHERE role_id IS NULL;

-- Default log settings
INSERT INTO public.log_settings (id, retention_days, auto_cleanup_enabled, system_log_retention_days, enable_docker_logs, filter_health_checks)
VALUES (gen_random_uuid(), 30, true, 7, true, true)
ON CONFLICT DO NOTHING;

-- Default exploit block rules (system rules)
-- The three rules with auto_disabled_at=now() (SQL Commands, SQL Keywords, XSS Special Characters)
-- ship disabled because simple keyword matching produces false positives on legitimate
-- search/CMS query strings. Marking them auto_disabled_at=now() on fresh install means
-- the one-shot upgrade UPDATE (see migration.go) will not re-clobber an admin's
-- conscious choice to re-enable from the UI. (GitHub Issue #123)
INSERT INTO public.exploit_block_rules (id, category, name, pattern, pattern_type, description, severity, enabled, is_system, sort_order, auto_disabled_at) VALUES
('4243721e-8f8d-4a2b-8496-0be62d50163f', 'sql_injection', 'SQL Union Select', E'(\\"|''|`)(.*)(union)(.*)(select)(\\"|''|`)', 'query_string', 'Blocks SQL UNION SELECT injection attempts', 'critical', true, true, 1, NULL),
('a5cb921c-2c10-475b-8753-a56e2af1e5ba', 'sql_injection', 'SQL Commands', E'(;|\\||`|>|<|\\^|@)', 'query_string', 'Blocks SQL command characters (semicolon, pipe, backtick, redirects) (disabled by default: matches common URL characters like @, <, >; high false-positive rate)', 'warning', false, true, 2, now()),
('41d1f7bf-9179-44cb-b41a-1685ce88d965', 'sql_injection', 'SQL Keywords', E'\\b(select|insert|update|delete|drop|truncate|alter|create|exec)\\b', 'query_string', 'Blocks common SQL keywords in query strings (disabled by default: matches plain English words like ''update''/''select'' in search queries; ModSecurity/CRS handles SQL injection detection more precisely)', 'warning', false, true, 3, now()),
('b890779f-757c-4461-a64a-dce59fb469e3', 'xss', 'Script Tags', '<script', 'query_string', 'Blocks script tag injection', 'critical', true, true, 10, NULL),
('27ed45b1-e030-4212-bc34-edc7e13a9695', 'xss', 'Event Handlers', 'on(click|load|error|mouseover|focus|blur|change|submit)=', 'query_string', 'Blocks JavaScript event handler injection', 'critical', true, true, 11, NULL),
('aa90285b-2986-46f9-80e6-99946327cd24', 'xss', 'Special Characters', '(;|<|>|"|%0A|%0D|%22|%3C|%3E|%00)', 'query_string', 'Blocks XSS special characters (semicolon, angle brackets, encoded newlines/quotes/null) (disabled by default: matches common characters in legitimate URL parameters like quotes; CRS provides more precise XSS detection)', 'warning', false, true, 12, now()),
('23b31cc1-0e43-49af-b9c9-4093fd0cbcdc', 'rfi', 'URL Parameter Injection', '[a-zA-Z0-9_]=https?://', 'query_string', 'Blocks URL values in query parameters (RFI)', 'critical', true, true, 20, NULL),
('7db3e194-8731-40c1-afaa-b7555c017a3f', 'rfi', 'Path Traversal Sequences', E'[a-zA-Z0-9_]=(\\.\\./)+', 'query_string', 'Blocks path traversal in parameters', 'critical', true, true, 21, NULL),
('650c5e4a-c373-4d99-9cac-9e86b55bcb33', 'rfi', 'Directory Traversal', E'\\.\\./', 'query_string', 'Blocks directory traversal patterns', 'warning', true, true, 22, NULL),
('c1e7f001-0000-4000-8000-000000000001', 'rfi', 'Dotenv File Access', E'/\\.env(\\.|$|/)', 'request_uri', 'Blocks access to .env config files (.env, .env.local, .env.production, ...)', 'critical', true, true, 23, NULL),
('f055a131-0596-419f-944a-cb7fa40f5c59', 'scanner', 'Nikto Scanner', 'nikto', 'user_agent', 'Blocks Nikto vulnerability scanner', 'critical', true, true, 30, NULL),
('f13159ab-0e9a-45ea-aa4b-03fde63bb3e6', 'scanner', 'SQLMap Tool', 'sqlmap', 'user_agent', 'Blocks SQLMap SQL injection tool', 'critical', true, true, 31, NULL),
('a9baaa39-ccd9-4f8a-82c0-e7d85f02cc2f', 'scanner', 'DirBuster', 'dirbuster', 'user_agent', 'Blocks DirBuster directory scanner', 'critical', true, true, 32, NULL),
('8208101f-eb91-4b86-8396-f295cd16d04b', 'scanner', 'Nmap Scanner', 'nmap', 'user_agent', 'Blocks Nmap network scanner', 'warning', true, true, 33, NULL),
('7efe59af-2d2a-405e-bbe8-951757e72ef4', 'scanner', 'Nessus Scanner', 'nessus', 'user_agent', 'Blocks Nessus vulnerability scanner', 'warning', true, true, 34, NULL),
('9a5f6bcb-ceec-47f1-9f8c-dadb815711fa', 'scanner', 'OpenVAS Scanner', 'openvas', 'user_agent', 'Blocks OpenVAS security scanner', 'warning', true, true, 35, NULL),
('ab3b4e85-08fd-49fe-b76d-3dc5cdf5a248', 'scanner', 'W3AF Scanner', 'w3af', 'user_agent', 'Blocks W3AF web scanner', 'warning', true, true, 36, NULL),
('eb60d9dd-1d53-4a42-b571-cef1d1314d4d', 'scanner', 'Acunetix Scanner', 'acunetix', 'user_agent', 'Blocks Acunetix web scanner', 'warning', true, true, 37, NULL),
('86fddcd3-30ca-43d3-bd46-34875e018395', 'scanner', 'Havij Tool', 'havij', 'user_agent', 'Blocks Havij SQL injection tool', 'critical', true, true, 38, NULL),
('bd7eeece-8f91-41a6-b06c-1ad69900512d', 'scanner', 'AppScan', 'appscan', 'user_agent', 'Blocks IBM AppScan', 'warning', true, true, 39, NULL),
('6ee9b160-9472-4584-9c83-8de7b955a4b5', 'scanner', 'WebScarab', 'webscarab', 'user_agent', 'Blocks WebScarab proxy', 'warning', true, true, 40, NULL),
('e78e2ef1-d710-409b-8a44-a03db3999b19', 'scanner', 'WebInspect', 'webinspect', 'user_agent', 'Blocks HP WebInspect', 'warning', true, true, 41, NULL),
('8ec83a35-dea8-4f51-9185-37035f0a4501', 'http_method', 'Dangerous Methods', '^(TRACE|TRACK|DEBUG|CONNECT)$', 'request_method', 'Blocks dangerous HTTP methods', 'warning', true, true, 50, NULL)
ON CONFLICT (id) DO NOTHING;

-- Filter subscription tables (v2.7.0+)
CREATE TABLE IF NOT EXISTS public.filter_subscriptions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    name text NOT NULL,
    description text,
    url text NOT NULL UNIQUE,
    format character varying(20) NOT NULL DEFAULT 'npg-json',
    type character varying(20) NOT NULL,
    enabled boolean DEFAULT true,
    refresh_type character varying(20) NOT NULL DEFAULT 'interval',
    refresh_value character varying(50) NOT NULL DEFAULT '24h',
    last_fetched_at timestamp with time zone,
    last_success_at timestamp with time zone,
    last_error text,
    entry_count integer DEFAULT 0,
    exclude_private_ips boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    source_entry_count integer DEFAULT 0 NOT NULL
);

CREATE TABLE IF NOT EXISTS public.filter_subscription_entries (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    value text NOT NULL,
    reason text,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, value)
);

CREATE INDEX IF NOT EXISTS idx_fse_subscription ON public.filter_subscription_entries(subscription_id);
CREATE INDEX IF NOT EXISTS idx_fse_value ON public.filter_subscription_entries(value);

CREATE TABLE IF NOT EXISTS public.filter_subscription_host_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    proxy_host_id uuid NOT NULL REFERENCES public.proxy_hosts(id) ON DELETE CASCADE,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, proxy_host_id)
);

CREATE INDEX IF NOT EXISTS idx_fshe_proxy_host ON public.filter_subscription_host_exclusions(proxy_host_id);

CREATE TABLE IF NOT EXISTS public.filter_subscription_entry_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    value text NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, value)
);

CREATE INDEX IF NOT EXISTS idx_fsee_subscription ON public.filter_subscription_entry_exclusions(subscription_id);

-- ============================================================================
-- UPGRADE SECTION: Add new columns for existing installations
-- This section uses ADD COLUMN IF NOT EXISTS to safely add columns
-- that may not exist in older database versions
-- ============================================================================

-- RBAC (#222) — DOCUMENTATION ONLY. The executable copy lives in
-- database/migration.go `upgrades` (three entries: tables + columns, the
-- users.role_id FK behind a duplicate_object guard, and the built-in role seed
-- plus the UPDATE that moves every pre-RBAC account to administrator).
--   CREATE TABLE IF NOT EXISTS public.roles (...);
--   CREATE UNIQUE INDEX IF NOT EXISTS roles_name_key ON public.roles (lower(name));
--   CREATE TABLE IF NOT EXISTS public.role_permissions (...);
--   ALTER TABLE public.users ADD COLUMN IF NOT EXISTS role_id uuid;
--   ALTER TABLE public.users ADD COLUMN IF NOT EXISTS must_change_password boolean DEFAULT false NOT NULL;
--   ALTER TABLE public.users ADD CONSTRAINT users_role_id_fkey ... ON DELETE RESTRICT;
--   INSERT built-in roles + role_permissions; UPDATE users SET role_id = administrator WHERE role_id IS NULL;

-- OIDC SSO (#227) — DOCUMENTATION ONLY. The executable copy lives in
-- database/migration.go `upgrades` (two entries: the three tables with their
-- indexes, then the foreign keys behind duplicate_object guards).
--   CREATE TABLE IF NOT EXISTS public.sso_providers (...);
--   CREATE UNIQUE INDEX IF NOT EXISTS sso_providers_slug_key ON public.sso_providers (lower(slug));
--   CREATE TABLE IF NOT EXISTS public.user_identities (...);
--   CREATE UNIQUE INDEX IF NOT EXISTS user_identities_user_provider_key ON public.user_identities (user_id, provider_id);
--   CREATE TABLE IF NOT EXISTS public.sso_login_states (...);

-- v2.41.0: sso_providers.trust_provider_email (#248)
-- DOCUMENTATION ONLY — the executable copy is in database/migration.go.
-- Authentik 2025.10 flipped its default email scope mapping to send
-- email_verified=false, which refuses every attempt to link an SSO identity to
-- an existing account. This lets an operator who controls the provider vouch
-- for its addresses. Default false — see the column comment above for why.
--   ALTER TABLE public.sso_providers ADD COLUMN IF NOT EXISTS trust_provider_email boolean DEFAULT false NOT NULL;
--   ALTER TABLE sso_providers ADD CONSTRAINT sso_providers_default_role_id_fkey ... ON DELETE RESTRICT;
--   ALTER TABLE user_identities ADD CONSTRAINT user_identities_{provider,user}_id_fkey ... ON DELETE CASCADE;
--   ALTER TABLE sso_login_states ADD CONSTRAINT sso_login_states_provider_id_fkey ... ON DELETE CASCADE;

-- Notifications (#221) — DOCUMENTATION ONLY. The executable copy lives in
-- database/migration.go `upgrades` (two entries: the three tables with their
-- indexes, then the foreign key behind a duplicate_object guard).
--   CREATE TABLE IF NOT EXISTS public.notification_channels (...);
--   ALTER TABLE public.notification_channels ADD COLUMN IF NOT EXISTS digest_events text[] DEFAULT '{}' NOT NULL;
--   ALTER TABLE public.notification_channels ADD COLUMN IF NOT EXISTS rich_format boolean DEFAULT true NOT NULL;
--   ALTER TABLE public.notification_channels ADD COLUMN IF NOT EXISTS language varchar(8) DEFAULT 'en' NOT NULL;
--   ALTER TABLE public.notification_channels ADD COLUMN IF NOT EXISTS dashboard_url text;
--   CREATE UNIQUE INDEX IF NOT EXISTS notification_channels_name_key ON public.notification_channels (lower(name));
--   CREATE TABLE IF NOT EXISTS public.notification_state (...);
--   ALTER TABLE public.notification_state ADD COLUMN IF NOT EXISTS subject_label varchar(255);
--   CREATE TABLE IF NOT EXISTS public.notification_outbox (...);
--   CREATE INDEX IF NOT EXISTS notification_outbox_due_idx ON public.notification_outbox (status, next_attempt_at);
--   ALTER TABLE notification_outbox ADD CONSTRAINT notification_outbox_channel_id_fkey ... ON DELETE CASCADE;

--   ALTER TABLE public.waf_rule_exclusions ADD COLUMN IF NOT EXISTS scope_type varchar(16) DEFAULT 'host' NOT NULL;
--   ALTER TABLE public.waf_rule_exclusions ADD COLUMN IF NOT EXISTS scope_value text DEFAULT '' NOT NULL;
--   ALTER TABLE public.waf_rule_exclusions DROP CONSTRAINT IF EXISTS waf_rule_exclusions_proxy_host_id_rule_id_key;
--   ALTER TABLE public.waf_rule_exclusions ADD CONSTRAINT waf_rule_exclusions_scope_key UNIQUE (proxy_host_id, rule_id, scope_type, scope_value);

-- Enum upgrades
ALTER TYPE public.block_reason ADD VALUE IF NOT EXISTS 'cloud_provider_challenge';
ALTER TYPE public.block_reason ADD VALUE IF NOT EXISTS 'cloud_provider_block';
-- 01056 to resolve issue 16
ALTER TYPE public.block_reason ADD VALUE IF NOT EXISTS 'access_denied';
-- v2.7.1: filter subscription block reason (Issue #86)
ALTER TYPE public.block_reason ADD VALUE IF NOT EXISTS 'filter_subscription';

-- proxy_hosts table upgrades
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS cache_static_only boolean DEFAULT true NOT NULL;
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS cache_ttl character varying(20) DEFAULT '7d'::character varying NOT NULL;
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS is_favorite boolean DEFAULT false NOT NULL;
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS proxy_request_buffering character varying(10) DEFAULT '';
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS config_status character varying(20) DEFAULT 'ok' NOT NULL;
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS config_error text;
-- v2.20.0: Docker container-name forward target (#150)
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS forward_container_name text;
-- v2.20.1: Docker container network (Issue #151) — records the user-picked network
-- so multi-network containers are not reconciled to a wrong-network IP. Existing
-- v2.20.0 rows get NULL and are skipped by the reconcile scheduler (safe mode).
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS forward_container_network text;
-- v2.23.0: proxy host ↔ DDNS opt-in (#157). FK to dns_providers is added in the
-- constraint section above for fresh installs; existing installs get it via migration.go.
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS ddns_enabled boolean DEFAULT false NOT NULL;
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS ddns_provider_id uuid;
-- v2.24.5: default Cloudflare proxied for this host's managed DDNS records (#160)
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS ddns_proxied boolean DEFAULT false NOT NULL;

-- auth_providers table upgrades
-- v2.28.0: Docker container target for the verify endpoint (#181). Mirrors the
-- proxy_hosts container pattern (#150/#151): provider_url stays the resolved
-- scheme://ip:port; these columns are the re-resolution reference. NULL = manual URL.
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS container_name text;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS container_network text;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS container_port integer;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS container_scheme text;
-- v2.28.0: container-reconcile health/status (observability; #181 follow-up). Runtime
-- state (NOT config) → excluded from backup export/import; repopulated by the scheduler.
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS last_resolved_ip text;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS last_reconcile_at timestamp with time zone;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS last_reconcile_status text;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS last_reconcile_error text;
ALTER TABLE public.auth_providers ADD COLUMN IF NOT EXISTS reconcile_fail_count integer DEFAULT 0 NOT NULL;

-- DDNS records (#154): keep registered hostnames' A records pointed at the server's public IPv4.
CREATE TABLE IF NOT EXISTS public.ddns_records (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL PRIMARY KEY,
    hostname character varying(253) NOT NULL,
    dns_provider_id uuid NOT NULL REFERENCES public.dns_providers(id) ON DELETE CASCADE,
    record_type character varying(8) DEFAULT 'A' NOT NULL,
    proxied boolean DEFAULT false NOT NULL,
    ttl integer DEFAULT 1 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    last_ip character varying(45) DEFAULT '' NOT NULL,
    last_synced_at timestamp with time zone,
    last_status character varying(16) DEFAULT '' NOT NULL,
    last_error text DEFAULT '' NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ddns_records_hostname_provider ON public.ddns_records (hostname, dns_provider_id);
-- v2.23.0: link a managed DDNS record back to its proxy host (#157). FK + ON DELETE
-- CASCADE added in the constraint section above (fresh installs) / migration.go (upgrades).
ALTER TABLE public.ddns_records ADD COLUMN IF NOT EXISTS proxy_host_id uuid;

-- v2.23.0: DDNS sync interval, minutes (#157). Scheduler reads this dynamically.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS ddns_check_interval_minutes integer DEFAULT 5 NOT NULL;

-- Add column comments
COMMENT ON COLUMN public.proxy_hosts.cache_static_only IS 'Only cache static assets (js, css, images, fonts) - excludes API paths';
COMMENT ON COLUMN public.proxy_hosts.cache_ttl IS 'Cache duration for static assets (e.g., 1h, 7d, 30m)';

-- upstreams table upgrades (v2.9.0+: Issue #108 - allow HTTPS upstream backends)
ALTER TABLE public.upstreams ADD COLUMN IF NOT EXISTS scheme character varying(10) DEFAULT 'http'::character varying NOT NULL;
COMMENT ON COLUMN public.upstreams.scheme IS 'Protocol used to reach upstream servers: http (default) or https';

-- logs upstream tracking (Issue #109 - show which load-balanced backend served the request)
-- Stored as text to preserve Nginx's comma-separated list on upstream retries (e.g. "10.0.0.1:8080, 10.0.0.2:8080")
ALTER TABLE public.logs ADD COLUMN IF NOT EXISTS upstream_addr text;
ALTER TABLE public.logs ADD COLUMN IF NOT EXISTS upstream_status text;
ALTER TABLE public.logs_partitioned ADD COLUMN IF NOT EXISTS upstream_addr text;
ALTER TABLE public.logs_partitioned ADD COLUMN IF NOT EXISTS upstream_status text;
COMMENT ON COLUMN public.logs_partitioned.upstream_addr IS 'Upstream server address(es) that handled the request. Comma-separated list on retries; last value is the final responder.';
COMMENT ON COLUMN public.logs_partitioned.upstream_status IS 'Upstream status code(s). Comma-separated list on retries; matches upstream_addr order.';

-- global_settings table upgrades (v2.4.0+)
ALTER TABLE public.global_settings ADD COLUMN IF NOT EXISTS proxy_buffering character varying(10) DEFAULT '';
ALTER TABLE public.global_settings ADD COLUMN IF NOT EXISTS proxy_request_buffering character varying(10) DEFAULT '';
ALTER TABLE public.global_settings ADD COLUMN IF NOT EXISTS ssl_ecdh_curve character varying(255) DEFAULT 'X25519MLKEM768:X25519:secp256r1:secp384r1'::character varying NOT NULL;

-- Filter subscription tables (v2.7.0+)
CREATE TABLE IF NOT EXISTS public.filter_subscriptions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    name text NOT NULL,
    description text,
    url text NOT NULL UNIQUE,
    format character varying(20) NOT NULL DEFAULT 'npg-json',
    type character varying(20) NOT NULL,
    enabled boolean DEFAULT true,
    refresh_type character varying(20) NOT NULL DEFAULT 'interval',
    refresh_value character varying(50) NOT NULL DEFAULT '24h',
    last_fetched_at timestamp with time zone,
    last_success_at timestamp with time zone,
    last_error text,
    entry_count integer DEFAULT 0,
    exclude_private_ips boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    source_entry_count integer DEFAULT 0 NOT NULL
);

CREATE TABLE IF NOT EXISTS public.filter_subscription_entries (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    value text NOT NULL,
    reason text,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, value)
);

CREATE INDEX IF NOT EXISTS idx_fse_subscription ON public.filter_subscription_entries(subscription_id);
CREATE INDEX IF NOT EXISTS idx_fse_value ON public.filter_subscription_entries(value);

CREATE TABLE IF NOT EXISTS public.filter_subscription_host_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    proxy_host_id uuid NOT NULL REFERENCES public.proxy_hosts(id) ON DELETE CASCADE,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, proxy_host_id)
);

CREATE INDEX IF NOT EXISTS idx_fshe_proxy_host ON public.filter_subscription_host_exclusions(proxy_host_id);

-- Filter subscription entry exclusions (v2.8.0+)
CREATE TABLE IF NOT EXISTS public.filter_subscription_entry_exclusions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES public.filter_subscriptions(id) ON DELETE CASCADE,
    value text NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    UNIQUE(subscription_id, value)
);

CREATE INDEX IF NOT EXISTS idx_fsee_subscription ON public.filter_subscription_entry_exclusions(subscription_id);

ALTER TABLE public.filter_subscriptions ADD COLUMN IF NOT EXISTS exclude_private_ips boolean DEFAULT false;
ALTER TABLE public.filter_subscriptions ADD COLUMN IF NOT EXISTS source_entry_count integer DEFAULT 0 NOT NULL;

-- ============================================================================
-- BUG FIXES (v1.3.9+)
-- ============================================================================

-- Fix 1: rule_id integer overflow (ModSecurity rules can exceed 2147483647)
-- Change rule_id from INTEGER to BIGINT for logs_partitioned (TimescaleDB hypertable)
-- This requires decompressing all chunks first if compression is enabled
DO $$
DECLARE
    current_type TEXT;
    chunk_record RECORD;
    is_timescaledb BOOLEAN := FALSE;
    cutoff_date TIMESTAMP WITH TIME ZONE := NOW() - INTERVAL '3 days';
BEGIN
    -- Check if rule_id is already BIGINT
    SELECT data_type INTO current_type
    FROM information_schema.columns
    WHERE table_schema = 'public'
    AND table_name = 'logs_partitioned'
    AND column_name = 'rule_id';

    -- Skip if table doesn't exist yet (new installation) or already BIGINT
    IF current_type IS NULL OR current_type = 'bigint' THEN
        RAISE NOTICE 'rule_id migration skipped (current type: %)', COALESCE(current_type, 'table not found');
        RETURN;
    END IF;

    -- Check if TimescaleDB is being used
    SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') INTO is_timescaledb;

    IF is_timescaledb THEN
        -- Step 1: Decompress all compressed chunks
        RAISE NOTICE 'TimescaleDB detected, decompressing chunks for rule_id migration...';
        FOR chunk_record IN
            SELECT format('%I.%I', chunk_schema, chunk_name) as chunk_full_name
            FROM timescaledb_information.chunks
            WHERE hypertable_name = 'logs_partitioned'
            AND is_compressed = true
        LOOP
            BEGIN
                EXECUTE format('SELECT decompress_chunk(%L, true)', chunk_record.chunk_full_name);
                RAISE NOTICE 'Decompressed: %', chunk_record.chunk_full_name;
            EXCEPTION WHEN OTHERS THEN
                RAISE NOTICE 'Failed to decompress: %, error: %', chunk_record.chunk_full_name, SQLERRM;
            END;
        END LOOP;

        -- Step 2: Alter the hypertable column
        RAISE NOTICE 'Altering rule_id to BIGINT...';
        ALTER TABLE public.logs_partitioned ALTER COLUMN rule_id TYPE BIGINT;
        RAISE NOTICE 'Column type changed to BIGINT';

        -- Step 3: Recompress old chunks (older than 3 days)
        RAISE NOTICE 'Recompressing old chunks...';
        FOR chunk_record IN
            SELECT format('%I.%I', chunk_schema, chunk_name) as chunk_full_name
            FROM timescaledb_information.chunks
            WHERE hypertable_name = 'logs_partitioned'
            AND is_compressed = false
            AND range_end < cutoff_date
        LOOP
            BEGIN
                EXECUTE format('SELECT compress_chunk(%L)', chunk_record.chunk_full_name);
                RAISE NOTICE 'Compressed: %', chunk_record.chunk_full_name;
            EXCEPTION WHEN OTHERS THEN
                RAISE NOTICE 'Failed to compress: %, error: %', chunk_record.chunk_full_name, SQLERRM;
            END;
        END LOOP;
        RAISE NOTICE 'Migration completed successfully';
    ELSE
        -- Standard PostgreSQL partitioned table
        BEGIN
            ALTER TABLE public.logs_partitioned ALTER COLUMN rule_id TYPE BIGINT;
        EXCEPTION WHEN OTHERS THEN
            RAISE NOTICE 'Failed to alter logs_partitioned: %', SQLERRM;
        END;

        -- Update native PostgreSQL partitions if they exist
        FOR chunk_record IN
            SELECT tablename FROM pg_tables
            WHERE schemaname = 'public' AND tablename LIKE 'logs_p%'
        LOOP
            BEGIN
                EXECUTE format('ALTER TABLE public.%I ALTER COLUMN rule_id TYPE BIGINT', chunk_record.tablename);
            EXCEPTION WHEN OTHERS THEN NULL;
            END;
        END LOOP;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'Migration error: %. Continuing...', SQLERRM;
END $$;

-- Fix 1b: body_bytes_sent integer overflow (large file downloads can exceed 2GB)
-- Change body_bytes_sent from INTEGER to BIGINT for logs_partitioned
DO $$
DECLARE
    current_type TEXT;
    chunk_record RECORD;
    is_timescaledb BOOLEAN := FALSE;
    cutoff_date TIMESTAMP WITH TIME ZONE := NOW() - INTERVAL '3 days';
BEGIN
    -- Check if body_bytes_sent is already BIGINT
    SELECT data_type INTO current_type
    FROM information_schema.columns
    WHERE table_schema = 'public'
    AND table_name = 'logs_partitioned'
    AND column_name = 'body_bytes_sent';

    -- Skip if table doesn't exist yet (new installation) or already BIGINT
    IF current_type IS NULL OR current_type = 'bigint' THEN
        RAISE NOTICE 'body_bytes_sent migration skipped (current type: %)', COALESCE(current_type, 'table not found');
        RETURN;
    END IF;

    -- Check if TimescaleDB is being used
    SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') INTO is_timescaledb;

    IF is_timescaledb THEN
        -- Step 1: Decompress all compressed chunks
        RAISE NOTICE 'TimescaleDB detected, decompressing chunks for body_bytes_sent migration...';
        FOR chunk_record IN
            SELECT format('%I.%I', chunk_schema, chunk_name) as chunk_full_name
            FROM timescaledb_information.chunks
            WHERE hypertable_name = 'logs_partitioned'
            AND is_compressed = true
        LOOP
            BEGIN
                EXECUTE format('SELECT decompress_chunk(%L, true)', chunk_record.chunk_full_name);
                RAISE NOTICE 'Decompressed: %', chunk_record.chunk_full_name;
            EXCEPTION WHEN OTHERS THEN
                RAISE NOTICE 'Failed to decompress: %, error: %', chunk_record.chunk_full_name, SQLERRM;
            END;
        END LOOP;

        -- Step 2: Alter the hypertable column
        RAISE NOTICE 'Altering body_bytes_sent to BIGINT...';
        ALTER TABLE public.logs_partitioned ALTER COLUMN body_bytes_sent TYPE BIGINT;
        RAISE NOTICE 'body_bytes_sent column type changed to BIGINT';

        -- Step 3: Recompress old chunks (older than 3 days)
        RAISE NOTICE 'Recompressing old chunks...';
        FOR chunk_record IN
            SELECT format('%I.%I', chunk_schema, chunk_name) as chunk_full_name
            FROM timescaledb_information.chunks
            WHERE hypertable_name = 'logs_partitioned'
            AND is_compressed = false
            AND range_end < cutoff_date
        LOOP
            BEGIN
                EXECUTE format('SELECT compress_chunk(%L)', chunk_record.chunk_full_name);
                RAISE NOTICE 'Compressed: %', chunk_record.chunk_full_name;
            EXCEPTION WHEN OTHERS THEN
                RAISE NOTICE 'Failed to compress: %, error: %', chunk_record.chunk_full_name, SQLERRM;
            END;
        END LOOP;
        RAISE NOTICE 'body_bytes_sent migration completed successfully';
    ELSE
        -- Standard PostgreSQL partitioned table
        BEGIN
            ALTER TABLE public.logs_partitioned ALTER COLUMN body_bytes_sent TYPE BIGINT;
        EXCEPTION WHEN OTHERS THEN
            RAISE NOTICE 'Failed to alter logs_partitioned: %', SQLERRM;
        END;

        -- Update native PostgreSQL partitions if they exist
        FOR chunk_record IN
            SELECT tablename FROM pg_tables
            WHERE schemaname = 'public' AND tablename LIKE 'logs_p%'
        LOOP
            BEGIN
                EXECUTE format('ALTER TABLE public.%I ALTER COLUMN body_bytes_sent TYPE BIGINT', chunk_record.tablename);
            EXCEPTION WHEN OTHERS THEN NULL;
            END;
        END LOOP;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'body_bytes_sent migration error: %. Continuing...', SQLERRM;
END $$;

-- Fix 1c: request_body_size integer overflow (large file uploads can exceed 2GB)
-- Change request_body_size from INTEGER to BIGINT for api_token_usage
DO $$
DECLARE
    current_type TEXT;
BEGIN
    SELECT data_type INTO current_type
    FROM information_schema.columns
    WHERE table_schema = 'public'
    AND table_name = 'api_token_usage'
    AND column_name = 'request_body_size';

    IF current_type IS NULL OR current_type = 'bigint' THEN
        RAISE NOTICE 'request_body_size migration skipped (current type: %)', COALESCE(current_type, 'table not found');
        RETURN;
    END IF;

    ALTER TABLE public.api_token_usage ALTER COLUMN request_body_size TYPE BIGINT;
    RAISE NOTICE 'request_body_size migrated to BIGINT';
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'request_body_size migration error: %. Continuing...', SQLERRM;
END $$;

-- Fix 2: Update challenge_tokens FK to SET NULL (prevents FK error when proxy_host is deleted)
-- First drop the existing constraint, then recreate with SET NULL
DO $$ BEGIN
    ALTER TABLE public.challenge_tokens DROP CONSTRAINT IF EXISTS challenge_tokens_proxy_host_id_fkey;
    ALTER TABLE public.challenge_tokens
        ADD CONSTRAINT challenge_tokens_proxy_host_id_fkey
        FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE SET NULL;
EXCEPTION WHEN OTHERS THEN NULL;
END $$;

-- v2.7.3: Global trusted IPs for bypassing all security features (Issue #90)
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS global_trusted_ips text DEFAULT '';

-- v2.26.0: opt-in flag to ALSO exempt global trusted IPs from ModSecurity/WAF
-- (#166). Default false. Canonical execution lives in migration.go upgrades.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS global_trusted_ips_bypass_waf boolean DEFAULT false NOT NULL;

-- v2.51.0: operator-configurable trusted proxies so real client IPs survive a
-- CDN/reverse proxy in front of NPG (#278). Defaults reproduce the previous
-- hardcoded behaviour exactly. Canonical execution lives in migration.go upgrades.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS trusted_proxy_cidrs text DEFAULT ''::text NOT NULL;
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS trusted_proxy_preset text DEFAULT 'none'::text NOT NULL;
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS real_ip_header text DEFAULT 'X-Forwarded-For'::text NOT NULL;

-- v2.51.0: the shipped defaults for per-container log levels / stdout exclusion
-- still named the pre-rename containers (npm-guard-*), so on a fresh install the
-- map matched nothing and npg-db / npg-ui silently fell through to 'info'.
-- Rewrites ONLY rows still holding the exact stale default — a row an operator
-- has customized is left alone. Canonical execution lives in migration.go upgrades.
ALTER TABLE public.system_settings ALTER COLUMN system_logs_levels SET DEFAULT '{"npg-db": "warn", "npg-ui": "warn", "npg-api": "info", "npg-proxy": "info"}'::jsonb;
ALTER TABLE public.system_settings ALTER COLUMN system_logs_stdout_excluded SET DEFAULT ARRAY['npg-proxy'::text];

-- v2.53.0: global fail2ban jail for traffic that matched no configured host
-- (#275). Canonical execution lives in migration.go upgrades.
CREATE TABLE IF NOT EXISTS public.global_fail2ban (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    max_retries integer DEFAULT 5 NOT NULL,
    find_time integer DEFAULT 600 NOT NULL,
    ban_time integer DEFAULT 3600 NOT NULL,
    fail_codes character varying(100) DEFAULT '400,444'::character varying NOT NULL,
    action character varying(20) DEFAULT 'log'::character varying NOT NULL,
    no_proxy_confirmed boolean DEFAULT false NOT NULL,
    count_binary_requests boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_fail2ban_singleton ON public.global_fail2ban USING btree ((true));

-- v2.8.4: Default language for public error pages (403, etc.) - Issue #105
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS ui_error_page_language character varying(10) DEFAULT 'auto'::character varying;

-- Performance: pg_trgm GIN indexes for ILIKE search on logs_partitioned
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS idx_logs_part_host_trgm ON logs_partitioned USING gin (host gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_logs_part_uri_trgm ON logs_partitioned USING gin (request_uri gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_logs_part_ua_trgm ON logs_partitioned USING gin (http_user_agent gin_trgm_ops);

-- v2.8.0: DB Performance composite indexes for logs_partitioned
-- idx_logs_part_host_ts and idx_logs_part_status_ts are retired; see the logs_partitioned
-- index retirement note below and retiredLogsPartitionedIndexes in database/migration.go.
-- CREATE INDEX IF NOT EXISTS idx_logs_part_host_ts ON logs_partitioned (host, timestamp DESC);
-- CREATE INDEX IF NOT EXISTS idx_logs_part_status_ts ON logs_partitioned (status_code, timestamp DESC) WHERE status_code IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_logs_part_proxy_host_ts ON logs_partitioned (proxy_host_id, timestamp DESC) WHERE proxy_host_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_logs_part_geo_ts ON logs_partitioned (geo_country_code, timestamp DESC) WHERE geo_country_code IS NOT NULL AND geo_country_code != '';
CREATE INDEX IF NOT EXISTS idx_logs_part_type_created ON logs_partitioned (log_type, created_at DESC);

-- Performance indexes for log queries (GitHub Issue #96)
CREATE INDEX IF NOT EXISTS idx_logs_part_block_reason ON logs_partitioned (block_reason) WHERE block_reason != 'none';
CREATE INDEX IF NOT EXISTS idx_logs_part_status_created ON logs_partitioned (status_code, created_at);

-- v2.13.18: Dashboard "blocked requests" — composite index bounded by created_at
-- (the partition key) so the dashboard summary query can prune partitions and
-- avoid scanning the full block_reason history. log_type='access' narrows the
-- partial index to the only log type that carries block_reason in practice.
CREATE INDEX IF NOT EXISTS idx_logs_part_block_reason_created
    ON logs_partitioned (created_at DESC, block_reason)
    WHERE block_reason != 'none' AND log_type = 'access';

-- Partial unique index to prevent duplicate NULL proxy_host_id rows per hour_bucket (GitHub Issue #96)
CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_stats_hourly_null_host_bucket
    ON dashboard_stats_hourly (hour_bucket) WHERE proxy_host_id IS NULL;

-- v2.9.0: IPv6 toggle
ALTER TABLE global_settings ADD COLUMN IF NOT EXISTS enable_ipv6 BOOLEAN NOT NULL DEFAULT TRUE;

-- v2.13.2 (issue #123): Exploit rule auto-disable marker
-- One-shot UPDATE in migration.go uses this column to avoid clobbering
-- admins who have consciously re-enabled the three overly-broad default rules.
ALTER TABLE public.exploit_block_rules ADD COLUMN IF NOT EXISTS auto_disabled_at timestamp with time zone;

-- v2.13.2 (issue #123): URI-scoped per-rule exploit exclusions
ALTER TABLE public.host_exploit_rule_exclusions ADD COLUMN IF NOT EXISTS uri_pattern text;
ALTER TABLE public.global_exploit_rule_exclusions ADD COLUMN IF NOT EXISTS uri_pattern text;

-- Drop legacy single-column UNIQUE constraints and replace with composite indexes
-- that include uri_pattern (so a rule can have multiple URI-scoped exclusions).
ALTER TABLE public.global_exploit_rule_exclusions
    DROP CONSTRAINT IF EXISTS global_exploit_rule_exclusions_rule_id_key;
ALTER TABLE public.host_exploit_rule_exclusions
    DROP CONSTRAINT IF EXISTS host_exploit_rule_exclusions_proxy_host_id_rule_id_key;

-- Rename legacy uq_* to idx_*_unique to match project convention (v2.13.2)
ALTER INDEX IF EXISTS uq_global_exploit_rule_exclusions_rule_uri
    RENAME TO idx_global_exploit_exclusions_rule_uri_unique;
ALTER INDEX IF EXISTS uq_host_exploit_rule_exclusions_host_rule_uri
    RENAME TO idx_host_exploit_exclusions_host_rule_uri_unique;
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_exploit_exclusions_rule_uri_unique
    ON public.global_exploit_rule_exclusions (rule_id, COALESCE(uri_pattern, ''));
CREATE UNIQUE INDEX IF NOT EXISTS idx_host_exploit_exclusions_host_rule_uri_unique
    ON public.host_exploit_rule_exclusions (proxy_host_id, rule_id, COALESCE(uri_pattern, ''));

-- v2.13.17: Backfill proxy_host_id indexes on per-host config tables.
-- UNIQUE(proxy_host_id) constraints exist but cannot serve plain lookups
-- + ORDER BY (planner falls back to seq scan at scale). Nginx config gen
-- pulls 7+ such tables per host; these indexes shave 10-50x off cold paths
-- on installs with hundreds of proxy hosts. Actual execution lives in
-- migration.go upgrades slice; this block documents canonical state for
-- fresh installs and future schema readers.
CREATE INDEX IF NOT EXISTS idx_banned_ips_host_banned_at
    ON public.banned_ips USING btree (proxy_host_id, banned_at DESC);
CREATE INDEX IF NOT EXISTS idx_bot_filters_proxy_host
    ON public.bot_filters USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_rate_limits_proxy_host
    ON public.rate_limits USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_security_headers_proxy_host
    ON public.security_headers USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_challenge_configs_proxy_host
    ON public.challenge_configs USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_upstreams_proxy_host
    ON public.upstreams USING btree (proxy_host_id);
CREATE INDEX IF NOT EXISTS idx_fail2ban_configs_proxy_host
    ON public.fail2ban_configs USING btree (proxy_host_id);

-- v2.13.18: Dashboard "blocked requests" composite index. Backfilled here for
-- consistency with the v2.13.17 backfill block above; the canonical CREATE is
-- earlier in this file (idx_logs_part_block_reason section), and the actual
-- execution against existing installs lives in migration.go upgrades slice.
-- The composite (created_at DESC, block_reason) lets the dashboard summary
-- query prune partitions by created_at — the partitioned table's partition
-- key — instead of falling back to a seq scan across every block_reason !=
-- 'none' row in history.
CREATE INDEX IF NOT EXISTS idx_logs_part_block_reason_created
    ON logs_partitioned (created_at DESC, block_reason)
    WHERE block_reason != 'none' AND log_type = 'access';

-- v2.17.0: Align global_settings DEFAULTs with the "performance" preset
-- shipped in code. The original DEFAULTs (worker_connections 1024,
-- keepalive_timeout 65, keepalive_requests 100) were conservative values
-- that pre-dated the explicit preset system; existing rows are NOT updated
-- so an operator's deliberate customization is preserved. Only new
-- installs and rows created after this migration pick up the new defaults.
-- Canonical execution lives in migration.go upgrades slice.
ALTER TABLE public.global_settings ALTER COLUMN worker_connections SET DEFAULT 8192;
ALTER TABLE public.global_settings ALTER COLUMN keepalive_timeout SET DEFAULT 30;
ALTER TABLE public.global_settings ALTER COLUMN keepalive_requests SET DEFAULT 1000;

-- v2.17.1: Raw log storage is mandatory since LogCollector depends on
-- /etc/nginx/logs/access_raw.log (file-tail switch in v2.14.2). Older
-- installs may have raw_log_enabled=false; flip them all and lock the
-- DEFAULT. Runtime guarantee in SystemSettingsHandler.EnsureRawLogEnabled
-- prevents the value from going false again via the API. Canonical
-- execution lives in migration.go upgrades slice.
UPDATE public.system_settings SET raw_log_enabled = true WHERE raw_log_enabled = false;
ALTER TABLE public.system_settings ALTER COLUMN raw_log_enabled SET DEFAULT true;

-- v2.30.0 (#195): opt-in to strip query strings from access logs (secrets in
-- ?apiKey=/?access_token= shouldn't land in access_raw.log / rotated archives).
-- Default off for back-compat. Canonical execution in migration.go upgrades.
ALTER TABLE public.global_settings ADD COLUMN IF NOT EXISTS access_log_strip_query boolean DEFAULT false NOT NULL;

-- v2.31.0 (#198): global default + per-host override for security options.
-- Slice 1 (GeoIP): singleton global_geo_restrictions (enabled OFF by default →
-- zero behavior change on upgrade) + geo_restrictions.disable_global for the
-- per-host 3-state (inherit/override/disable). Resolution is service-layer;
-- nginx templates are unchanged. Canonical execution in migration.go upgrades.
CREATE TABLE IF NOT EXISTS public.global_geo_restrictions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    mode character varying(20) DEFAULT 'blacklist'::character varying NOT NULL,
    countries text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_ips text[] DEFAULT '{}'::text[],
    allow_private_ips boolean DEFAULT true,
    allow_search_bots boolean DEFAULT false,
    challenge_mode boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT global_geo_restrictions_mode_check CHECK (((mode)::text = ANY ((ARRAY['whitelist'::character varying, 'blacklist'::character varying])::text[])))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_geo_restrictions_singleton ON public.global_geo_restrictions USING btree ((true));
ALTER TABLE public.geo_restrictions ADD COLUMN IF NOT EXISTS disable_global boolean DEFAULT false NOT NULL;

-- Slice 2 (Bot Filter): singleton global_bot_filters (enabled OFF by default →
-- zero behavior change on upgrade) + bot_filters.disable_global. Same 3-state,
-- service-layer resolution, templates unchanged. Canonical execution in migration.go.
CREATE TABLE IF NOT EXISTS public.global_bot_filters (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    block_bad_bots boolean DEFAULT true,
    block_ai_bots boolean DEFAULT false,
    allow_search_engines boolean DEFAULT true,
    block_suspicious_clients boolean DEFAULT false,
    custom_blocked_agents text,
    custom_allowed_agents text,
    challenge_suspicious boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_bot_filters_singleton ON public.global_bot_filters USING btree ((true));
ALTER TABLE public.bot_filters ADD COLUMN IF NOT EXISTS disable_global boolean DEFAULT false NOT NULL;

-- Slice 3 (Security Headers): singleton global_security_headers (enabled OFF by
-- default → zero behavior change on upgrade) + security_headers.disable_global.
-- Same 3-state, service-layer resolution, templates unchanged. Canonical execution
-- in migration.go.
CREATE TABLE IF NOT EXISTS public.global_security_headers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    hsts_enabled boolean DEFAULT true,
    hsts_max_age integer DEFAULT 31536000,
    hsts_include_subdomains boolean DEFAULT true,
    hsts_preload boolean DEFAULT false,
    x_frame_options character varying(50) DEFAULT 'SAMEORIGIN'::character varying,
    x_content_type_options boolean DEFAULT true,
    x_xss_protection boolean DEFAULT true,
    referrer_policy character varying(100) DEFAULT 'strict-origin-when-cross-origin'::character varying,
    content_security_policy text,
    permissions_policy text,
    custom_headers jsonb DEFAULT '{}'::jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_security_headers_singleton ON public.global_security_headers USING btree ((true));
ALTER TABLE public.security_headers ADD COLUMN IF NOT EXISTS disable_global boolean DEFAULT false NOT NULL;

-- Slice 4 (Cloud Provider): singleton global_cloud_providers (empty blocked list
-- by default → zero behavior change on upgrade) + geo_restrictions.cloud_disable_global
-- (SEPARATE from geo disable_global — a host can inherit geo yet override cloud).
-- No explicit enabled flag: the global default is "active" when blocked_providers
-- is non-empty. Service-layer resolution, templates unchanged. Canonical in migration.go.
CREATE TABLE IF NOT EXISTS public.global_cloud_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    blocked_providers text[] DEFAULT '{}'::text[] NOT NULL,
    challenge_mode boolean DEFAULT false,
    allow_search_bots boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_cloud_providers_singleton ON public.global_cloud_providers USING btree ((true));
ALTER TABLE public.geo_restrictions ADD COLUMN IF NOT EXISTS cloud_disable_global boolean DEFAULT false NOT NULL;

-- Slice 5 (Rate Limit): singleton global_rate_limits (enabled OFF by default →
-- zero behavior change on upgrade) + rate_limits.disable_global. The nginx
-- limit_req zone stays per-host (unique zone name per host); the global default
-- only supplies the RPS/burst/etc values an inheriting host's zone uses.
-- Service-layer resolution, templates unchanged. Canonical in migration.go.
CREATE TABLE IF NOT EXISTS public.global_rate_limits (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    requests_per_second integer DEFAULT 50,
    burst_size integer DEFAULT 100,
    zone_size character varying(10) DEFAULT '10m'::character varying,
    limit_by character varying(20) DEFAULT 'ip'::character varying,
    limit_response integer DEFAULT 429,
    whitelist_ips text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_rate_limits_singleton ON public.global_rate_limits USING btree ((true));
ALTER TABLE public.rate_limits ADD COLUMN IF NOT EXISTS disable_global boolean DEFAULT false NOT NULL;

-- Slice 6 (WAF mode/paranoia): singleton global_waf (enabled OFF by default →
-- zero behavior change on upgrade) + proxy_hosts.waf_use_global. A host with
-- waf_use_global=true inherits the global enabled/mode/paranoia/threshold; the
-- default false keeps every existing host on its own WAF columns. WAF/ModSecurity
-- changes only take effect after a proxy container restart (reload does not
-- reparse ModSec rules) — same systemic behavior as per-host WAF edits.
-- Service-layer resolution onto the config-time host, templates unchanged.
CREATE TABLE IF NOT EXISTS public.global_waf (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    mode character varying(20) DEFAULT 'detection'::character varying,
    paranoia_level integer DEFAULT 1,
    anomaly_threshold integer DEFAULT 5,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    waf_since timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_global_waf_anomaly_threshold CHECK (((anomaly_threshold >= 1) AND (anomaly_threshold <= 100))),
    CONSTRAINT chk_global_waf_paranoia_level CHECK (((paranoia_level >= 1) AND (paranoia_level <= 4)))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_global_waf_singleton ON public.global_waf USING btree ((true));
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS waf_use_global boolean DEFAULT false NOT NULL;

-- Stream proxy: enforce listener uniqueness at the DB level so two concurrent
-- creates cannot both succeed when they target the same (host, port, protocol).
-- The service layer's CheckStreamListenConflicts still runs first for nicer
-- error messaging, but the index is the source of truth that survives TOCTOU
-- and direct DB writes. Canonical execution lives in migration.go upgrades slice.
CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_hosts_stream_listener_unique
    ON public.proxy_hosts (stream_listen_host, stream_listen_port, stream_protocol)
    WHERE proxy_type = 'stream' AND enabled = true AND stream_listen_port > 0;

-- v2.24.7: logs_partitioned index ensure (documentation only — canonical
-- execution lives in migration.go ensureLogsPartitionedIndexes).
-- The background hypertable migration creates a NEW table (with only four
-- idx_logs_ht_* basics) and renames the original to logs_partitioned_backup,
-- which KEEPS every original idx_logs_part_* index name. From then on every
-- `CREATE INDEX IF NOT EXISTS idx_logs_part_*` silently no-ops (the name
-- exists — on the wrong table), so upgraded installs ran the hypertable
-- with almost no indexes (incl. the pg_trgm search indexes from
-- 011_trgm_indexes, whose one-shot schema_migrations gate also never re-ran).
-- ensureLogsPartitionedIndexes runs after the swap and on every boot: it
-- reclaims names squatted by logs_partitioned_backup (DROP INDEX — the backup
-- is verification-only) and builds the canonical index set on the live table
-- using timescaledb.transaction_per_chunk to keep ingest unblocked.

-- logs_partitioned index retirement — DOCUMENTATION ONLY. The executable copy is
-- retireLogsPartitionedIndexes in database/migration.go, called first by
-- ensureLogsPartitionedIndexes on every boot. Seven btrees are no longer built:
--   idx_logs_part_log_type, idx_logs_part_timestamp, idx_logs_part_type_timestamp,
--   idx_logs_part_host_ts, idx_logs_part_status_ts, idx_logs_part_status_code,
--   idx_logs_part_block_reason_ts
-- Measured on an attack-day mix (3M rows), no filter, sort, dashboard or autocomplete
-- query got slower without them once the log list serves the time sort from created_at,
-- and the sparse indexes TimescaleDB derives for compressed chunks stayed the same.
-- Together they cost about 377 MB per uncompressed day on the busiest install and seven
-- index writes per insert. idx_logs_part_status_created stays (it serves the status
-- sort), and so do the three pg_trgm indexes (without them URI/User-Agent filters and
-- autocomplete searches take seconds instead of milliseconds).
-- Each DROP runs in its own transaction under lock_timeout '3s'; a drop that cannot get
-- its locks rolls back and is retried on the next boot. The upgrades entries that
-- created four of them on every boot are gone. The native-partition CREATE section
-- above still declares all seven: on a fresh install that table becomes
-- logs_partitioned_backup and is dropped while empty.
-- Never retire idx_logs_ht_* or logs_hypertable_created_at_idx: each has an identical
-- canonical twin, and a chunk created after both existed carries ONE physical index for
-- the pair, owned by whichever was created first. Dropping the owner leaves that chunk
-- without the index its twin still promises. The retirement skips any index with an
-- identical index that stays.

-- v2.32.0: cloudflare_tunnel singleton (Phase 1 token mode)
CREATE TABLE IF NOT EXISTS public.cloudflare_tunnel (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    enabled boolean DEFAULT false,
    token text DEFAULT ''::text NOT NULL,
    mode character varying(20) DEFAULT 'token'::character varying NOT NULL,
    api_token text DEFAULT ''::text NOT NULL,
    catchall_enabled boolean DEFAULT false NOT NULL,
    catchall_applied_service text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT chk_cloudflare_tunnel_mode CHECK (((mode)::text = ANY ((ARRAY['token'::character varying, 'managed'::character varying])::text[])))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cloudflare_tunnel_singleton ON public.cloudflare_tunnel USING btree ((true));

-- v2.33.0: log_filter_presets (saved log filter presets, #210)
CREATE TABLE IF NOT EXISTS public.log_filter_presets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    log_type text DEFAULT 'access'::text NOT NULL,
    filter jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT log_filter_presets_pkey PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS idx_log_filter_presets_log_type ON public.log_filter_presets USING btree (log_type);

-- v2.38.0: case-insensitive uniqueness on users.email (#240)
-- DOCUMENTATION ONLY — the executable copy is in database/migration.go.
-- SSO account linking compares lower(email); the existing users_email_key is
-- case-sensitive, so two accounts differing only in case could both exist and
-- linking would pick one arbitrarily.
--   CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON public.users (lower(email));

-- v2.48.0: Cloudflare Tunnel managed mode (#267)
-- Cloudflare API token, catch-all toggle, and the service URL NPG last wrote
-- into the tunnel's hostname-less catch-all rule — stored so "our" rule stays
-- identifiable for safe restore even after NGINX_HTTPS_PORT changes.
ALTER TABLE public.cloudflare_tunnel ADD COLUMN IF NOT EXISTS api_token text DEFAULT ''::text NOT NULL;
ALTER TABLE public.cloudflare_tunnel ADD COLUMN IF NOT EXISTS catchall_enabled boolean DEFAULT false NOT NULL;
ALTER TABLE public.cloudflare_tunnel ADD COLUMN IF NOT EXISTS catchall_applied_service text DEFAULT ''::text NOT NULL;

-- v2.56.0: banned_ips upsert arbiter indexes — DOCUMENTATION ONLY.
-- The executable copy lives in database/migration.go `upgrades` (five
-- order-dependent entries). banIP now writes with ON CONFLICT, which needs its
-- arbiter index to exist; both partial unique indexes were previously declared
-- only in the CREATE section above, so an upgraded install could be missing
-- them and every ban would fail with 42P10. The legacy non-partial index is
-- dropped first: while it exists Postgres infers it as a second arbiter and a
-- global ban silently updates a host-scoped row instead of being created.
-- Duplicates are cleared before the CREATEs because a unique index cannot be
-- built over them; the newest row per scope survives.
--   DROP INDEX IF EXISTS idx_banned_ips_ip_address;
--   DELETE FROM public.banned_ips a USING public.banned_ips b
--     WHERE a.proxy_host_id IS NULL AND b.proxy_host_id IS NULL
--       AND a.ip_address = b.ip_address
--       AND (a.banned_at, a.id) < (b.banned_at, b.id);
--   DELETE FROM public.banned_ips a USING public.banned_ips b
--     WHERE a.proxy_host_id IS NOT NULL AND b.proxy_host_id IS NOT NULL
--       AND a.ip_address = b.ip_address AND a.proxy_host_id = b.proxy_host_id
--       AND (a.banned_at, a.id) < (b.banned_at, b.id);
--   CREATE UNIQUE INDEX IF NOT EXISTS idx_banned_ips_ip_global_unique ...;  -- already in CREATE section
--   CREATE UNIQUE INDEX IF NOT EXISTS idx_banned_ips_ip_host_unique ...;    -- already in CREATE section

-- v2.57.0: proxy host tags — free-form labels for grouping the host list.
-- Executable copy lives in database/migration.go `upgrades` (two entries).
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS tags text[] DEFAULT '{}'::text[] NOT NULL;
CREATE INDEX IF NOT EXISTS idx_proxy_hosts_tags ON public.proxy_hosts USING gin (tags);

-- v2.57.0: logs_partitioned.rule_id — DOCUMENTATION ONLY, deliberately NOT executable.
-- 001_init.sql above declares rule_id bigint. database/migration.go's hardcoded
-- `CREATE TABLE IF NOT EXISTS logs_hypertable` used to declare `integer`, and that
-- function rebuilds the table and RENAMEs it over logs_partitioned on FRESH installs,
-- so every install created before this fix is stuck on int4 (#297). The declaration is
-- now bigint, which repairs new installs.
--
-- v2.57.1 repairs existing installs, but only where the repair is free. Measured on
-- pg17/timescaledb: with any chunk compressed the server refuses outright --
--   ERROR: operation not supported on hypertables with compressed chunks
-- -- so the only route would be decompressing every chunk (~12.5x expansion on disk)
-- during boot. Uncompressed it costs ~0.5s per 100k rows, which is the shape of an
-- install young enough not to have compressed yet. So the upgrade widens when there
-- are zero compressed chunks and logs a warning otherwise; either way it can never
-- fail the boot. Executable copy lives in database/migration.go `upgrades`.
--   DO $$ ... ALTER TABLE public.logs_partitioned ALTER COLUMN rule_id TYPE bigint ... $$;
--
-- Column drift between this file and migrateToTimescaleDB()'s two hand-typed lists is
-- now caught by database/migration_hypertable_columns_test.go, which compares all three
-- lists by name, by type and by position.

-- #312: DuckDNS tokens left in ddns_records.last_error — DOCUMENTATION ONLY.
-- The DuckDNS updater stored net/http's error for a failed request, which quotes the
-- update URL, token= included. New errors no longer carry it and a record that syncs
-- again overwrites its own, but a disabled record is never synced again, so existing
-- installs get a one-time scrub. A fresh install has no such rows. Executable copy
-- lives in database/migration.go `upgrades`.
--   UPDATE public.ddns_records
--      SET last_error = regexp_replace(last_error, '(token=)[^&"<[:space:]]+', '\1[redacted]', 'g')
--    WHERE last_error ~ 'token=[^[&"<[:space:]]';

-- URL-borne credentials left in certificate and notification errors — DOCUMENTATION ONLY.
-- lego quoted the DuckDNS update URL, token= included, in a failed DNS-01 issuance or
-- renewal (certificates.error_message, certificate_history.message and .logs, the
-- cert.renewal_failed notification), and net/http's `Post "<URL>": ...` for a failed
-- delivery put the Telegram bot token or the whole Discord or webhook URL — itself the
-- credential — into notification_channels.last_error and notification_outbox.last_error.
-- New text no longer carries them, but a stored row is replayed until something
-- overwrites it, so existing installs get a one-time scrub, recorded in schema_migrations
-- as 'credential_scrub_v1' in the same transaction (reading every jsonb row as text on
-- each boot cost seconds on a long certificate history). A fresh install has no such rows
-- and only records the marker. shapes is redact.ShapesPattern; request_url keeps the
-- scheme and host of the URL a failed delivery names and cuts the path, query or fragment
-- after it. A scrubbed certificate gets the upgrade time as updated_at (its trigger).
-- Executable copy lives in database/migration.go `upgrades`.
--   DO $$
--   DECLARE
--       shapes CONSTANT text := '(token=)[A-Za-z0-9._~%+-]+|(/bot)[0-9]+:[A-Za-z0-9_-]+|(/api/(?:v[0-9]+/)?webhooks/)[0-9]+/[A-Za-z0-9_-]+|(/services/)T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+';
--       kept CONSTANT text := '\1\2\3\4[redacted]';
--       request_url CONSTANT text := '((?:Get|Post) "https?://[^/?#"]+)(?!/\[redacted\]")[/?#](?:[^"\\]|\\.)+"';
--   BEGIN
--       IF EXISTS (SELECT 1 FROM schema_migrations WHERE version = 'credential_scrub_v1') THEN
--           RETURN;
--       END IF;
--       UPDATE public.certificates SET error_message = regexp_replace(error_message, shapes, kept, 'g')
--        WHERE error_message ~ shapes;
--       UPDATE public.certificate_history SET message = regexp_replace(message, shapes, kept, 'g')
--        WHERE message ~ shapes;
--       UPDATE public.certificate_history SET logs = regexp_replace(logs::text, shapes, kept, 'g')::jsonb
--        WHERE logs::text ~ shapes;
--       IF to_regclass('public.notification_state') IS NOT NULL THEN
--           UPDATE public.notification_state SET last_detail = regexp_replace(last_detail, shapes, kept, 'g')
--            WHERE last_detail ~ shapes;
--       END IF;
--       IF to_regclass('public.notification_channels') IS NOT NULL THEN
--           UPDATE public.notification_channels
--              SET last_error = regexp_replace(regexp_replace(last_error, shapes, kept, 'g'), request_url, '\1/[redacted]"', 'g')
--            WHERE last_error ~ shapes OR last_error ~ request_url;
--       END IF;
--       IF to_regclass('public.notification_outbox') IS NOT NULL THEN
--           UPDATE public.notification_outbox
--              SET last_error = regexp_replace(regexp_replace(last_error, shapes, kept, 'g'), request_url, '\1/[redacted]"', 'g')
--            WHERE last_error ~ shapes OR last_error ~ request_url;
--           UPDATE public.notification_outbox SET payload = regexp_replace(payload::text, shapes, kept, 'g')::jsonb
--            WHERE payload::text ~ shapes;
--       END IF;
--       INSERT INTO schema_migrations (version) VALUES ('credential_scrub_v1') ON CONFLICT DO NOTHING;
--   END $$;

-- Logs compressed after 1 day — DOCUMENTATION ONLY.
-- The logs_partitioned compression policy used to compress a chunk once it was 7 days
-- old, and an uncompressed day is about ten times its compressed size, so a busy install
-- kept a week of uncompressed chunks on disk. New installs get a 1-day policy from
-- setupTimescaleDBCompression in database/migration.go, created only when there is no
-- policy (add_compression_policy given other arguments only warns, and would do so on
-- every boot). Existing installs move once, and only while the policy still holds the
-- old default of exactly 7 days: a value the operator chose is kept. The one-shot is
-- recorded in schema_migrations as 'logs_compress_after_1d_v1' in the same transaction,
-- so going back to 7 days afterwards also sticks. A fresh install has no policy when
-- this runs and only records the marker. The side tables (system_logs, challenge_logs,
-- audit_logs) keep 7 days. Executable copy lives in database/migration.go `upgrades`.
--   DO $$
--   DECLARE
--       jid integer;
--       cfg jsonb;
--       cur interval;
--   BEGIN
--       IF EXISTS (SELECT 1 FROM schema_migrations WHERE version = 'logs_compress_after_1d_v1') THEN
--           RETURN;
--       END IF;
--       IF to_regclass('timescaledb_information.jobs') IS NOT NULL THEN
--           SELECT j.job_id, j.config INTO jid, cfg
--             FROM timescaledb_information.jobs j
--            WHERE j.proc_name = 'policy_compression'
--              AND j.hypertable_schema = 'public'
--              AND j.hypertable_name = 'logs_partitioned'
--            ORDER BY j.job_id
--            LIMIT 1;
--           IF jid IS NOT NULL AND jsonb_typeof(cfg->'compress_after') = 'string' THEN
--               BEGIN
--                   cur := (cfg->>'compress_after')::interval;
--               EXCEPTION WHEN others THEN
--                   cur := NULL;
--               END;
--               IF cur = interval '7 days' THEN
--                   PERFORM alter_job(jid, config => jsonb_set(cfg, '{compress_after}', to_jsonb('1 day'::text)));
--                   RAISE NOTICE '[Migration] logs_partitioned compression policy (job %) moved from 7 days to 1 day', jid;
--               END IF;
--           END IF;
--       END IF;
--       INSERT INTO schema_migrations (version) VALUES ('logs_compress_after_1d_v1') ON CONFLICT DO NOTHING;
--   END $$;

-- Raw log reclaim: state of the opt-in job in Settings > Maintenance that removes the
-- raw_log copies of access and error lines kept inside old compressed log history (the
-- analysis columns and WAF event records stay). One row per job (a singleton) and one row
-- per day it works on, so a stop or an API restart resumes where it was. Operational
-- state only: no foreign keys, and deliberately not part of backup export/import.
-- EXECUTABLE: a fresh install runs this whole file once, which creates them here; the
-- identical copy in database/migration.go `upgrades` creates them on existing installs.
CREATE TABLE IF NOT EXISTS public.raw_log_reclaim_job (
    id boolean DEFAULT true NOT NULL,
    status character varying(20) DEFAULT 'idle'::character varying NOT NULL,
    max_chunks integer,
    requested_at timestamp with time zone,
    requested_by text,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    last_error text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT raw_log_reclaim_job_pkey PRIMARY KEY (id),
    CONSTRAINT chk_raw_log_reclaim_job_singleton CHECK (id),
    CONSTRAINT chk_raw_log_reclaim_job_status CHECK (status IN ('idle', 'running', 'paused', 'done', 'failed'))
);
CREATE TABLE IF NOT EXISTS public.raw_log_reclaim_chunks (
    chunk_name text NOT NULL,
    range_start timestamp with time zone NOT NULL,
    range_end timestamp with time zone NOT NULL,
    state character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    bytes_before bigint,
    bytes_after bigint,
    raw_bytes bigint,
    batches_nulled integer,
    update_xid bigint,
    attempts integer DEFAULT 0 NOT NULL,
    conn_losses integer DEFAULT 0 NOT NULL,
    last_error text,
    worked_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT raw_log_reclaim_chunks_pkey PRIMARY KEY (chunk_name),
    CONSTRAINT chk_raw_log_reclaim_chunks_state CHECK (state IN ('pending', 'nulled', 'done', 'skipped', 'gone', 'failed'))
);
-- raw_log_reclaim_chunks.conn_losses (lost database connections in a row while the day
-- was worked on; three fail it) — DOCUMENTATION ONLY: the CREATE TABLE above has it, and
-- database/migration.go `upgrades` adds it to tables created before it existed:
--   ALTER TABLE public.raw_log_reclaim_chunks ADD COLUMN IF NOT EXISTS conn_losses integer DEFAULT 0 NOT NULL;

-- Raw log retention by days takes over from the rotated-file count — DOCUMENTATION ONLY.
-- The raw-log logrotate stanza now deletes rotated files by age (maxage
-- raw_log_retention_days); raw_log_rotate_count is no longer rendered. Under the old
-- stanza one file was cut a day, so N files kept about N days, more than the retention
-- whenever the count was larger. Existing installs get retention raised to the count
-- where it was larger, bounded by the install's age in days plus one (no file is older
-- than the install) and by 3650, never lowered; it runs once, recorded in
-- schema_migrations as 'raw_log_retention_by_days_v1'. A fresh install has nothing to
-- carry over and only records the marker. Executable copy lives in
-- database/migration.go `upgrades`; model.RawLogRetentionHandover applies the same rule
-- to backups made before the archive columns existed.
--   DO $$
--   BEGIN
--       IF EXISTS (SELECT 1 FROM schema_migrations WHERE version = 'raw_log_retention_by_days_v1') THEN
--           RETURN;
--       END IF;
--       UPDATE public.system_settings
--          SET raw_log_retention_days = GREATEST(raw_log_retention_days,
--                  LEAST(raw_log_rotate_count,
--                        floor(extract(epoch FROM (now() - created_at)) / 86400)::int + 1,
--                        3650))
--        WHERE raw_log_rotate_count > raw_log_retention_days
--          AND raw_log_retention_days < 3650;
--       INSERT INTO schema_migrations (version) VALUES ('raw_log_retention_by_days_v1') ON CONFLICT DO NOTHING;
--   END $$;

-- Raw log archive directory: settled rotated raw logs move to another disk or a NAS share
-- bound at NPG_RAW_LOG_ARCHIVE_DIR (default /archive) on the api service, once an
-- operator has initialised it (marker file .npg-raw-log-archive). Off by default.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS raw_log_archive_enabled boolean DEFAULT false NOT NULL;
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS raw_log_archive_retention_days integer DEFAULT 365 NOT NULL;

-- Dashboard response time: how many requests each hourly average covers (the requests
-- with a measured time of at most 60 seconds, WebSocket upgrades left out; see
-- averagedRequestFilter). The 24h figure weights each hour's average by it;
-- total_requests also counts instant answers, which have no time, and those left out.
-- The hourly rollup fills it; the last 25 hours are rebuilt at every boot.
ALTER TABLE public.dashboard_stats_hourly ADD COLUMN IF NOT EXISTS timed_requests bigint DEFAULT 0 NOT NULL;

-- Resumable historical proxy-host hourly rollup checkpoint (matches migration.go).
CREATE TABLE IF NOT EXISTS public.traffic_hourly_backfill (
    id smallint PRIMARY KEY CHECK (id = 1),
    next_hour timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Domain entries in access lists (#320): an allowed DNS name is stored as a placeholder
-- row (directive 'deny', address 'all', hostname = the name). A version that does not
-- know the column renders that row as "deny all", so a downgrade, or a backup restored
-- into an older version, closes the list instead of opening it. The CREATE TABLE above
-- has the column and its CHECK, the index block has the index; this adds the column to
-- tables created before it existed.
ALTER TABLE public.access_list_items ADD COLUMN IF NOT EXISTS hostname character varying(253);
-- DOCUMENTATION ONLY: database/migration.go `upgrades` adds the column and the CHECK in
-- one entry (the CHECK only while no constraint of that name exists, so a fresh install,
-- which has it from the CREATE TABLE above, logs no failed upgrade), then the index:
--   ALTER TABLE public.access_list_items ADD CONSTRAINT access_list_items_hostname_check CHECK (...);
--   CREATE INDEX IF NOT EXISTS idx_access_list_items_hostname ON public.access_list_items USING btree (hostname) WHERE (hostname IS NOT NULL);

-- State of every DNS name the IP lists use (#320): the addresses the include files
-- publish, the review state and its reason, the pinned CNAME target, the last published
-- addresses and the generation nginx was last seen to load. One row per name, shared by
-- every list that uses the name, so no foreign keys. Backups carry only the review state,
-- the CNAME pin and the last published addresses; the rest is rebuilt by the scheduler.
-- EXECUTABLE: a fresh install runs this whole file once, which creates it here; the
-- identical copy in database/migration.go `upgrades` creates it on existing installs.
CREATE TABLE IF NOT EXISTS public.dns_entry_states (
    hostname character varying(253) NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    review_reason character varying(20),
    disabled boolean DEFAULT false NOT NULL,
    unused_since timestamp with time zone,
    published text[] DEFAULT '{}'::text[] NOT NULL,
    last_applied text[] DEFAULT '{}'::text[] NOT NULL,
    empty_cause character varying(12),
    generation bigint DEFAULT 0 NOT NULL,
    applied_generation bigint DEFAULT 0 NOT NULL,
    revoke_pending_since timestamp with time zone,
    candidate text[],
    candidate_seen smallint DEFAULT 0 NOT NULL,
    replace_open boolean DEFAULT false NOT NULL,
    v4_state character varying(16),
    v6_state character varying(16),
    v4_code character varying(32),
    v6_code character varying(32),
    v4_observed text[],
    v6_observed text[],
    v4_answer_at timestamp with time zone,
    v6_answer_at timestamp with time zone,
    v4_notfound smallint DEFAULT 0 NOT NULL,
    v6_notfound smallint DEFAULT 0 NOT NULL,
    canonical_name character varying(253),
    canonical_seen character varying(253),
    warnings text[] DEFAULT '{}'::text[] NOT NULL,
    change_times bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    last_checked_at timestamp with time zone,
    last_changed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT dns_entry_states_pkey PRIMARY KEY (hostname),
    CONSTRAINT chk_dns_entry_states_status CHECK (status IN ('pending', 'ok', 'stale', 'expired', 'rejected', 'not_found', 'needs_review')),
    CONSTRAINT chk_dns_entry_states_empty_cause CHECK (empty_cause IS NULL OR empty_cause IN ('replace', 'lapse', 'disabled', 'restored', 'unused')),
    CONSTRAINT chk_dns_entry_states_hostname CHECK (hostname ~ '^[a-z0-9.-]{1,253}$')
);

-- Tunables of the DNS names in IP lists (#320): the on/off switch, the check interval, the
-- minimum gap between the reloads DNS changes cause, the grace for failed lookups and the
-- limits. One JSON object read as model.DNSEntrySettings: a missing key takes its default
-- and a value out of range is clamped when read, so '{}' means every default.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS dns_entry_settings jsonb DEFAULT '{}'::jsonb NOT NULL;

-- Domain names in the exception lists (#320): URI block exceptions, priority allow and
-- rate limit exceptions (each per host and global) and the global trusted list. A text[]
-- on each list row, '{}' when the list has none, so the names go with their row: a host's
-- go when the host is deleted. A version that does not know the columns names the
-- columns it reads and writes, so it never sees the names. The CREATE TABLEs above have
-- them; this adds them to tables created before they existed.
ALTER TABLE public.uri_blocks ADD COLUMN IF NOT EXISTS exception_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.global_uri_blocks ADD COLUMN IF NOT EXISTS exception_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.geo_restrictions ADD COLUMN IF NOT EXISTS allowed_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.global_geo_restrictions ADD COLUMN IF NOT EXISTS allowed_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.rate_limits ADD COLUMN IF NOT EXISTS whitelist_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.global_rate_limits ADD COLUMN IF NOT EXISTS whitelist_hostnames text[] DEFAULT '{}'::text[] NOT NULL;
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS global_trusted_hostnames text[] DEFAULT '{}'::text[] NOT NULL;

-- Seconds an old nginx worker keeps its connections after a reload (#358).
-- NULL takes the built-in default, 0 waits for every connection.
ALTER TABLE public.global_settings ADD COLUMN IF NOT EXISTS worker_shutdown_timeout integer;

-- Key type for new ACME certificates (#364): rsa2048, ec256 or ec384.
ALTER TABLE public.certificates ADD COLUMN IF NOT EXISTS key_type character varying(10) DEFAULT 'rsa2048'::character varying NOT NULL;

-- A name the header shows to tell NPG instances apart (#369). Empty shows none.
ALTER TABLE public.system_settings ADD COLUMN IF NOT EXISTS instance_name character varying(32) DEFAULT ''::character varying NOT NULL;

-- Access log lines of a proxy host that are not stored (#347): every line, or the lines
-- with one of the listed status codes or methods or under one of the path prefixes. One
-- row for each host with rules; a host without one stores every line.
CREATE TABLE IF NOT EXISTS public.proxy_host_log_rules (
    proxy_host_id uuid NOT NULL,
    skip_all boolean DEFAULT false NOT NULL,
    skip_statuses text[] DEFAULT '{}'::text[] NOT NULL,
    skip_methods text[] DEFAULT '{}'::text[] NOT NULL,
    skip_paths text[] DEFAULT '{}'::text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT proxy_host_log_rules_pkey PRIMARY KEY (proxy_host_id),
    CONSTRAINT proxy_host_log_rules_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE
);

-- Fail2ban leaves private and link-local addresses alone when this is on (#384).
-- Read by every jail, the per-host ones included.
ALTER TABLE public.global_fail2ban ADD COLUMN IF NOT EXISTS ignore_private_ips boolean DEFAULT false NOT NULL;

-- The port a request arrived on ($server_port), shown in the log detail (#389).
ALTER TABLE public.logs_partitioned ADD COLUMN IF NOT EXISTS server_port integer;

-- CRS 941310 off by default — DOCUMENTATION ONLY.
-- The rule looks for the bytes 0xBC and 0xBE (a US-ASCII trick only old Internet Explorer
-- fell for), which sit inside most non-English UTF-8 characters, so a post with an HTML
-- closing tag and Korean, CJK, Cyrillic or German text trips it. It starts out as a global
-- WAF rule exclusion the settings page lists and can re-enable, added once and recorded as
-- 'crs_941310_default_off_v1' so a rule turned back on stays on. upgrades run on a fresh
-- install too, so this file does not insert the row itself.
-- Executable copy lives in database/migration.go `upgrades`.
--   DO $$
--   BEGIN
--       IF EXISTS (SELECT 1 FROM schema_migrations WHERE version = 'crs_941310_default_off_v1') THEN
--           RETURN;
--       END IF;
--       INSERT INTO public.global_waf_rule_exclusions (rule_id, rule_category, rule_description, reason, disabled_by)
--       VALUES ('941310', 'XSS', 'US-ASCII Malformed Encoding XSS Filter',
--               'Off by default: non-English UTF-8 text next to an HTML tag trips it. Turn it back on here if you need it.', 'system')
--       ON CONFLICT (rule_id) DO NOTHING;
--       INSERT INTO schema_migrations (version) VALUES ('crs_941310_default_off_v1') ON CONFLICT DO NOTHING;
--   END $$;

-- One TCP/UDP connection of a stream host, read from stream_raw.log (#392).
ALTER TYPE public.log_type ADD VALUE IF NOT EXISTS 'stream';

-- A host's Fail2ban can follow the global max retries, find time and ban time.
-- Hosts still at the starting values (5, 600, 3600) follow it from the upgrade
-- on. The UPDATE runs only when the column is added, so a host later switched
-- to its own values is not flipped back.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = 'public' AND table_name = 'fail2ban_configs' AND column_name = 'use_global') THEN
        ALTER TABLE public.fail2ban_configs ADD COLUMN use_global boolean DEFAULT false NOT NULL;
        UPDATE public.fail2ban_configs SET use_global = true
        WHERE max_retries = 5 AND find_time = 600 AND ban_time = 3600;
    END IF;
END $$;

-- The operator's word that no CDN or reverse proxy sits in front of NPG. With it
-- the global jail runs with Trusted Proxies empty; without it, it stays inert (#415).
ALTER TABLE public.global_fail2ban ADD COLUMN IF NOT EXISTS no_proxy_confirmed boolean DEFAULT false NOT NULL;

-- A new host's fail2ban counts 403 only: 401 is a normal auth step for git,
-- container registries and logged-out web apps (#414). Existing rows keep theirs.
ALTER TABLE public.fail2ban_configs ALTER COLUMN fail_codes SET DEFAULT '403';

-- An empty container name or network means none, as everywhere else (#417).
-- Rows stored with '' were picked up as container-backed hosts.
UPDATE public.proxy_hosts SET forward_container_name = NULL WHERE forward_container_name = '';
UPDATE public.proxy_hosts SET forward_container_network = NULL WHERE forward_container_network = '';

-- New installs no longer copy every access line to docker logs (#409); the
-- record NPG keeps (access_raw.log, the log screens) does not depend on it.
-- Existing installs keep what they had: on the boot that changes the default,
-- one that never saved Global Settings, and so ran on the built-in values with
-- the copy on, gets those values written down. Skipped on a fresh install,
-- whose column starts at false.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'global_settings'
                 AND column_name = 'access_log_enabled' AND column_default = 'true') THEN
        INSERT INTO public.global_settings (id, keepalive_timeout, client_header_buffer_size, large_client_header_buffers, client_body_timeout, client_header_timeout, send_timeout, proxy_connect_timeout, proxy_send_timeout, proxy_read_timeout, gzip_min_length, brotli_enabled, ssl_ciphers, resolver, limit_conn_per_ip, limit_req_rate, limit_req_burst, access_log_enabled)
        SELECT gen_random_uuid(), 65, '1k', '4 8k', 90, 90, 90, 90, 90, 90, 1000, true, 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305', '8.8.8.8 8.8.4.4 valid=300s', 200, 100, 200, true
        WHERE NOT EXISTS (SELECT 1 FROM public.global_settings);
        ALTER TABLE public.global_settings ALTER COLUMN access_log_enabled SET DEFAULT false;
    END IF;
END $$;

-- The column defaults now match the built-in values the API uses until Global
-- Settings is first saved. A row created later (the first save of a single
-- field, Reset) took the old defaults instead: brotli off, 60 s timeouts, a
-- shorter cipher list and a different resolver, among others. Existing rows are
-- not touched.
ALTER TABLE public.global_settings
    ALTER COLUMN keepalive_timeout SET DEFAULT 65,
    ALTER COLUMN client_header_buffer_size SET DEFAULT '1k',
    ALTER COLUMN large_client_header_buffers SET DEFAULT '4 8k',
    ALTER COLUMN client_body_timeout SET DEFAULT 90,
    ALTER COLUMN client_header_timeout SET DEFAULT 90,
    ALTER COLUMN send_timeout SET DEFAULT 90,
    ALTER COLUMN proxy_connect_timeout SET DEFAULT 90,
    ALTER COLUMN proxy_send_timeout SET DEFAULT 90,
    ALTER COLUMN proxy_read_timeout SET DEFAULT 90,
    ALTER COLUMN gzip_min_length SET DEFAULT 1000,
    ALTER COLUMN brotli_enabled SET DEFAULT true,
    ALTER COLUMN ssl_ciphers SET DEFAULT 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305',
    ALTER COLUMN resolver SET DEFAULT '8.8.8.8 8.8.4.4 valid=300s',
    ALTER COLUMN limit_conn_per_ip SET DEFAULT 200,
    ALTER COLUMN limit_req_rate SET DEFAULT 100,
    ALTER COLUMN limit_req_burst SET DEFAULT 200;

-- The global jail can also count requests nginx could not read as HTTP and
-- logged with no host, such as a TLS handshake sent to port 80 (#411).
ALTER TABLE public.global_fail2ban ADD COLUMN IF NOT EXISTS count_binary_requests boolean DEFAULT false NOT NULL;

-- Maintenance mode (#419): a host's switch and its own page, and the page
-- shared by every host in maintenance without one.
CREATE TABLE IF NOT EXISTS public.proxy_host_maintenance (
    proxy_host_id uuid NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    html text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT proxy_host_maintenance_pkey PRIMARY KEY (proxy_host_id),
    CONSTRAINT proxy_host_maintenance_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS public.maintenance_page (
    html text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_maintenance_page_singleton ON public.maintenance_page USING btree ((true));

-- Host monitor: the hosts whose outages are not watched for.
CREATE TABLE IF NOT EXISTS public.proxy_host_monitor (
    proxy_host_id uuid NOT NULL,
    alerts boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT proxy_host_monitor_pkey PRIMARY KEY (proxy_host_id),
    CONSTRAINT proxy_host_monitor_proxy_host_id_fkey FOREIGN KEY (proxy_host_id) REFERENCES public.proxy_hosts(id) ON DELETE CASCADE
);

-- Since when a site, or the default for all sites, has run its present WAF
-- settings: a count of what they would have blocked starts there. Written by the
-- statements that change them, and never backed up: a restored host starts over.
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS waf_since timestamp with time zone DEFAULT now() NOT NULL;
ALTER TABLE public.global_waf ADD COLUMN IF NOT EXISTS waf_since timestamp with time zone DEFAULT now() NOT NULL;
-- migration.go then records 'waf_since_v1' in schema_migrations, on a new install too:
-- a waf_since no later than that is the time of the upgrade, not of a change.

-- NPG got this host its HTTPS and decides, when the first certificate arrives,
-- whether visitors are sent from HTTP to it.
ALTER TABLE public.proxy_hosts ADD COLUMN IF NOT EXISTS ssl_force_https_pending boolean DEFAULT false NOT NULL;

-- A new install checks its sites for attacks from the start, and only writes
-- down what it finds: "Normal, log only" for every site that follows the
-- default. Only in this file, which runs once, on an empty database: in
-- migration.go it would start on every install that has never opened the page.
-- The restore of a backup without a default takes the row away as long as
-- nobody has changed it; model.SeededGlobalWAFID is how it is told apart.
INSERT INTO public.global_waf (id, enabled, mode, paranoia_level, anomaly_threshold)
VALUES ('6e706700-0000-4000-8000-000000000001', true, 'detection', 1, 5) ON CONFLICT DO NOTHING;

-- Rules about the form of a request that everyday apps on a home server do not
-- keep: calendars and file sync (WebDAV), git, Android uploads, resumable
-- uploads. They say nothing about an attack, so a new install starts without
-- them. The rules page lists them and can switch them on.
INSERT INTO public.global_waf_rule_exclusions (rule_id, rule_category, rule_description, reason, disabled_by) VALUES
    ('911100', 'METHOD', 'Method is not allowed by policy',
     'Off by default: calendars, contacts and file sync (WebDAV) use other methods.', 'system'),
    ('920420', 'PROTOCOL', 'Request content type is not allowed by policy',
     'Off by default: git, calendars and file uploads send other content types.', 'system'),
    ('920450', 'PROTOCOL', 'HTTP header is restricted by policy',
     'Off by default: WebDAV, resumable uploads and curl send these headers.', 'system'),
    ('922120', 'MULTIPART', 'Content-Transfer-Encoding was deprecated by rfc7578 in 2015 and should not be used',
     'Off by default: uploads from Android apps send it.', 'system')
ON CONFLICT DO NOTHING;

-- Keys of blocklist addresses in names and download errors — DOCUMENTATION ONLY.
-- Until v3.0.0 a list added without a name had its address as the name, and net/http
-- quoted the address in filter_subscriptions.last_error, both with the key of a paid or
-- private list; callers who may only read see them. A fresh install has no such rows.
-- Executable copy lives in database/migration.go `upgrades`.
--   UPDATE public.filter_subscriptions
--      SET name = regexp_replace(split_part(name, '?', 1), '//[^/]*@', '//')
--    WHERE name = url AND url ~ '(\?|//[^/]*@)';
--   UPDATE public.filter_subscriptions
--      SET last_error = regexp_replace(regexp_replace(last_error, '("https?://)[^"/?]*@', '\1', 'g'), '("https?://[^"?]*\?)[^"]*"', '\1[redacted]"', 'g')
--    WHERE last_error ~ '"https?://[^"]*[?@]';
