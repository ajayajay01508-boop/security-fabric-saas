# Zeus Attack Graph Intelligence Architecture

## Overview
Phase 4 introduces the **Zeus Attack Graph Intelligence Engine** on top of Cloud Zeus 2.0's PostgreSQL + pgvector + Kafka + FastAPI + React stack. No separate graph database (such as Neo4j) is used; versioned nodes, edges, snapshots, computed attack paths, and MITRE ATT&CK STIX 2.1 mappings are stored in PostgreSQL with composite tenant-aware foreign keys and `FORCE ROW LEVEL SECURITY`.

## Core Pipeline
1. **Read-Only Cloud Discovery (`app/connectors/aws/discovery.py`)**: Collects STS caller context, IAM identities/policies/trusts/boundaries, EC2/VPC/SG/ELBv2 network topology, S3/RDS/KMS/Secrets Manager metadata (never object contents or secret values), and IAM Access Analyzer `ListFindingsV2` (never auto-creating paid analyzers).
2. **Graph Normalization (`app/attack_graph/builders.py`)**: `IdentityGraphBuilder`, `NetworkGraphBuilder`, and `PermissionRelationshipBuilder` emit provider-neutral `GraphNodeContract` and `GraphEdgeContract` records with explicit provenance (`observed`, `provider_reported`, `policy_derived`, `inferred_potential`, `analyst_hypothesis`).
3. **Persistence & Versioning (`app/attack_graph/repository.py`)**: `GraphRepository` upserts nodes and edges idempotently by `(tenant_id, external_id)` and `(tenant_id, source_node_id, target_node_id, edge_type)`, expiring previously active edges absent from the latest snapshot.
4. **Attack Path Engine (`app/attack_graph/engine.py`)**: `GraphTraversalService` uses NetworkX bounded shortest/K-shortest simple paths with cycle prevention, `PathValidationService` enforces active/non-denied edges, and `AttackPathScoringService` computes deterministic 0–100 scores independent of Gemini.
5. **MITRE ATT&CK & Gemini Explanation (`app/attack_graph/mitre.py`, `explainer.py`)**: Maps path edges to official STIX 2.1 (`stix2`) techniques and optionally generates grounded `gemini-4-hydrogen` path explanations without altering risk scores or creating graph edges.
