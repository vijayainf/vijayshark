-- IMS Copilot — Enterprise PostgreSQL 16 Schema
-- Supports millions of SIP/Diameter/RTP/DNS/SCTP events with composite & BRIN indexing

CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- Enum types
DO $$ BEGIN
    CREATE TYPE network_function_enum AS ENUM (
        'UE', 'P-CSCF', 'I-CSCF', 'S-CSCF', 'E-CSCF', 'BGCF', 'MGCF',
        'TAS', 'SBC', 'MRF', 'PCRF', 'PCF', 'HSS', 'UDM', 'UDR',
        'SMF', 'AMF', 'IMS_AS', 'DNS', 'UNKNOWN'
    );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE call_state_enum AS ENUM (
        'SUCCESS', 'FAILED', 'INCOMPLETE', 'CANCELLED',
        'BUSY', 'USER_NOT_FOUND', 'TIMEOUT', 'DECLINED'
    );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE capture_status_enum AS ENUM (
        'UPLOADING', 'QUEUED', 'PARSING', 'CORRELATING', 'ANALYZING', 'COMPLETED', 'FAILED'
    );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- 1. Captures & Chunked Upload Tracking
CREATE TABLE IF NOT EXISTS captures (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    filename VARCHAR(512) NOT NULL,
    file_format VARCHAR(16) NOT NULL CHECK (file_format IN ('pcap', 'pcapng')),
    file_size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256 VARCHAR(64),
    storage_path TEXT NOT NULL,
    status capture_status_enum NOT NULL DEFAULT 'UPLOADING',
    progress_pct NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    total_packets BIGINT NOT NULL DEFAULT 0,
    total_sip_calls BIGINT NOT NULL DEFAULT 0,
    total_diameter_sessions BIGINT NOT NULL DEFAULT 0,
    failed_calls BIGINT NOT NULL DEFAULT 0,
    error_message TEXT,
    uploaded_by VARCHAR(128) NOT NULL DEFAULT 'noc-engineer',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS upload_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    capture_id UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    total_size_bytes BIGINT NOT NULL,
    chunk_size_bytes BIGINT NOT NULL,
    total_chunks INTEGER NOT NULL,
    received_chunks INTEGER[] NOT NULL DEFAULT '{}',
    bytes_received BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Network Elements Registry (IP/Port/Host -> IMS NF Topology)
CREATE TABLE IF NOT EXISTS network_elements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(128) NOT NULL,
    nf_type network_function_enum NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    port INTEGER,
    fqdn VARCHAR(255),
    diameter_host VARCHAR(255),
    diameter_realm VARCHAR(255),
    site VARCHAR(128) DEFAULT 'core-dc-1',
    vendor VARCHAR(128),
    description TEXT,
    is_auto_discovered BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (ip_address, port, nf_type)
);

CREATE INDEX IF NOT EXISTS idx_ne_ip ON network_elements(ip_address);
CREATE INDEX IF NOT EXISTS idx_ne_diam_host ON network_elements(diameter_host);

-- 3. SIP Calls (Session Builder Output)
CREATE TABLE IF NOT EXISTS sip_calls (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    capture_id UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    call_id VARCHAR(512) NOT NULL,
    procedure_type VARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
    caller_uri VARCHAR(512),
    callee_uri VARCHAR(512),
    caller_msisdn VARCHAR(64),
    callee_msisdn VARCHAR(64),
    impu VARCHAR(512),
    impi VARCHAR(512),
    initial_method VARCHAR(32) NOT NULL,
    final_response_code INTEGER,
    final_reason_phrase VARCHAR(255),
    q850_cause INTEGER,
    call_state call_state_enum NOT NULL DEFAULT 'INCOMPLETE',
    failure_node network_function_enum,
    failure_node_name VARCHAR(128),
    failure_node_ip VARCHAR(64),
    failure_packet_number BIGINT,
    source_ip VARCHAR(64),
    destination_ip VARCHAR(64),
    start_time TIMESTAMPTZ,
    end_time TIMESTAMPTZ,
    duration_ms DOUBLE PRECISION DEFAULT 0.0,
    packet_count INTEGER NOT NULL DEFAULT 0,
    has_media_rtp BOOLEAN NOT NULL DEFAULT FALSE,
    compliance_score INTEGER NOT NULL DEFAULT 100,
    ladder_ascii TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (capture_id, call_id)
);

CREATE INDEX IF NOT EXISTS idx_sip_calls_capture_state ON sip_calls(capture_id, call_state);
CREATE INDEX IF NOT EXISTS idx_sip_calls_call_id ON sip_calls USING gin (call_id gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_sip_calls_caller_msisdn ON sip_calls(caller_msisdn);
CREATE INDEX IF NOT EXISTS idx_sip_calls_callee_msisdn ON sip_calls(callee_msisdn);
CREATE INDEX IF NOT EXISTS idx_sip_calls_impu ON sip_calls(impu);
CREATE INDEX IF NOT EXISTS idx_sip_calls_impi ON sip_calls(impi);
CREATE INDEX IF NOT EXISTS idx_sip_calls_failure_node ON sip_calls(failure_node);

-- 4. Diameter Sessions (Cx/Dx, Rx, Gx Correlated Transactions)
CREATE TABLE IF NOT EXISTS diameter_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    capture_id UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    sip_call_id UUID REFERENCES sip_calls(id) ON DELETE SET NULL,
    session_id VARCHAR(512) NOT NULL,
    application_id BIGINT NOT NULL DEFAULT 0,
    interface_name VARCHAR(16) NOT NULL DEFAULT 'Cx',
    command_code INTEGER NOT NULL,
    command_abbrev VARCHAR(16) NOT NULL,
    origin_host VARCHAR(255),
    destination_host VARCHAR(255),
    origin_ip VARCHAR(64),
    destination_ip VARCHAR(64),
    public_identity VARCHAR(512),
    user_name VARCHAR(512),
    framed_ip VARCHAR(64),
    result_code INTEGER,
    experimental_result_code INTEGER,
    result_name VARCHAR(128),
    is_error BOOLEAN NOT NULL DEFAULT FALSE,
    request_frame BIGINT,
    answer_frame BIGINT,
    start_time TIMESTAMPTZ,
    end_time TIMESTAMPTZ,
    latency_ms DOUBLE PRECISION,
    correlation_method VARCHAR(64),
    correlation_confidence NUMERIC(4,2) DEFAULT 0.00,
    avp_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_diam_capture ON diameter_sessions(capture_id);
CREATE INDEX IF NOT EXISTS idx_diam_sip_call ON diameter_sessions(sip_call_id);
CREATE INDEX IF NOT EXISTS idx_diam_session_id ON diameter_sessions USING gin (session_id gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_diam_pub_id ON diameter_sessions(public_identity);
CREATE INDEX IF NOT EXISTS idx_diam_user_name ON diameter_sessions(user_name);

-- 5. Protocol Events (Streaming Multi-Protocol Packet Timeline)
CREATE TABLE IF NOT EXISTS protocol_events (
    id BIGSERIAL PRIMARY KEY,
    capture_id UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    sip_call_id UUID REFERENCES sip_calls(id) ON DELETE SET NULL,
    diameter_session_id UUID REFERENCES diameter_sessions(id) ON DELETE SET NULL,
    frame_number BIGINT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    rel_time_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    protocol VARCHAR(24) NOT NULL,
    transport VARCHAR(16),
    src_ip VARCHAR(64) NOT NULL,
    src_port INTEGER,
    dst_ip VARCHAR(64) NOT NULL,
    dst_port INTEGER,
    src_nf network_function_enum NOT NULL DEFAULT 'UNKNOWN',
    dst_nf network_function_enum NOT NULL DEFAULT 'UNKNOWN',
    src_node_name VARCHAR(128),
    dst_node_name VARCHAR(128),
    call_id VARCHAR(512),
    diam_session_id VARCHAR(512),
    method_or_cmd VARCHAR(64),
    response_code INTEGER,
    cseq VARCHAR(64),
    is_request BOOLEAN NOT NULL DEFAULT TRUE,
    is_error BOOLEAN NOT NULL DEFAULT FALSE,
    packet_len INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    headers JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_events_capture_frame ON protocol_events(capture_id, frame_number);
CREATE INDEX IF NOT EXISTS idx_events_sip_call ON protocol_events(sip_call_id, frame_number);
CREATE INDEX IF NOT EXISTS idx_events_call_id ON protocol_events(capture_id, call_id);
CREATE INDEX IF NOT EXISTS idx_events_protocol ON protocol_events(capture_id, protocol);

-- 6. Root Cause Analysis & 3GPP Compliance Findings
CREATE TABLE IF NOT EXISTS root_cause_analysis (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    capture_id UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    sip_call_id UUID NOT NULL UNIQUE REFERENCES sip_calls(id) ON DELETE CASCADE,
    failure_node network_function_enum,
    failure_node_name VARCHAR(128),
    failure_reason VARCHAR(512) NOT NULL,
    summary TEXT NOT NULL,
    likely_causes JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_packets JSONB NOT NULL DEFAULT '[]'::jsonb,
    compliance_violations JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    confidence_score NUMERIC(4,2) NOT NULL DEFAULT 0.90,
    analyzed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rca_capture ON root_cause_analysis(capture_id);
CREATE INDEX IF NOT EXISTS idx_rca_failure_node ON root_cause_analysis(failure_node);

-- Default well-known lab/core NF seed entries (can be extended via UI/API)
INSERT INTO network_elements (name, nf_type, ip_address, port, fqdn, site, description, is_auto_discovered)
VALUES
    ('PCSCF01', 'P-CSCF', '10.10.1.10', 5060, 'pcscf01.ims.mnc001.mcc001.3gppnetwork.org', 'core-dc-1', 'Primary P-CSCF edge proxy', FALSE),
    ('ICSCF01', 'I-CSCF', '10.10.2.10', 5060, 'icscf01.ims.mnc001.mcc001.3gppnetwork.org', 'core-dc-1', 'Interrogating CSCF', FALSE),
    ('SCSCF01', 'S-CSCF', '10.10.3.10', 5060, 'scscf01.ims.mnc001.mcc001.3gppnetwork.org', 'core-dc-1', 'Serving CSCF registrar & session controller', FALSE),
    ('TAS01',   'TAS',    '10.10.4.10', 5060, 'tas01.ims.mnc001.mcc001.3gppnetwork.org',   'core-dc-1', 'Telephony Application Server', FALSE),
    ('SBC01',   'SBC',    '10.10.5.10', 5060, 'sbc01.ims.mnc001.mcc001.3gppnetwork.org',   'core-dc-1', 'Access/Interconnect Session Border Controller', FALSE),
    ('HSS01',   'HSS',    '10.10.6.10', 3868, 'hss01.ims.mnc001.mcc001.3gppnetwork.org',   'core-dc-1', 'Home Subscriber Server (Cx/Sh)', FALSE),
    ('PCRF01',  'PCRF',   '10.10.7.10', 3868, 'pcrf01.ims.mnc001.mcc001.3gppnetwork.org',  'core-dc-1', 'Policy and Charging Rules Function (Rx/Gx)', FALSE)
ON CONFLICT DO NOTHING;
