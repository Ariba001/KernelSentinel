-- MeshSentinel Database Schema
-- Requires PostgreSQL 16+ with pgvector extension

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "vector";

-- 1. Microservice Node Registry
CREATE TABLE IF NOT EXISTS cluster_services (
    service_id VARCHAR(128) PRIMARY KEY,
    namespace VARCHAR(64) NOT NULL DEFAULT 'default',
    cgroup_path TEXT,
    pod_ip INET,
    risk_score FLOAT DEFAULT 0.0,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Microservice Flow Records
CREATE TABLE IF NOT EXISTS service_flows (
    flow_id UUID DEFAULT uuid_generate_v4() PRIMARY KEY,
    src_service VARCHAR(128) REFERENCES cluster_services(service_id),
    dst_service VARCHAR(128) REFERENCES cluster_services(service_id),
    src_ip INET NOT NULL,
    dst_ip INET NOT NULL,
    src_port INT NOT NULL,
    dst_port INT NOT NULL,
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    ja3_hash VARCHAR(32),
    ja4_hash VARCHAR(36),
    is_tls_tunnel BOOLEAN DEFAULT FALSE,
    payload_violations JSONB DEFAULT '[]'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_service_flows_time ON service_flows (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_service_flows_src_dst ON service_flows (src_service, dst_service);

-- 3. Dynamic Node Embeddings
CREATE TABLE IF NOT EXISTS node_embeddings (
    id BIGSERIAL PRIMARY KEY,
    service_id VARCHAR(128) REFERENCES cluster_services(service_id) ON DELETE CASCADE,
    snapshot_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    embedding vector(64) NOT NULL,
    reconstruction_loss FLOAT NOT NULL,
    is_anomaly BOOLEAN DEFAULT FALSE
);

-- HNSW Vector Index for High-Dimensional Cosine Search
CREATE INDEX IF NOT EXISTS idx_node_embeddings_hnsw
ON node_embeddings
USING hnsw (embedding vector_cosine_ops)
WITH (m = 16, ef_construction = 64);

-- 4. Security Anomalies and MITRE TTPs
CREATE TABLE IF NOT EXISTS security_anomalies (
    anomaly_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    service_id VARCHAR(128) REFERENCES cluster_services(service_id),
    anomaly_type VARCHAR(64) NOT NULL,
    mitre_tactic VARCHAR(64) NOT NULL,
    mitre_technique VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence_score FLOAT NOT NULL,
    evidence JSONB NOT NULL,
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    status VARCHAR(16) DEFAULT 'OPEN'
);

CREATE INDEX IF NOT EXISTS idx_anomalies_status ON security_anomalies (status, severity);
