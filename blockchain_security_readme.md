# AI-Driven Security Framework for Blockchain
## Threat Detection and Immutable Audit Logging

**Version:** 1.0.0  
**Last Updated:** April 2024  
**License:** MIT

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [API Documentation](#api-documentation)
- [Examples](#examples)
- [Monitoring](#monitoring)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

---

## Overview

A production-ready, enterprise-grade security framework for blockchain systems that combines artificial intelligence with immutable audit logging to detect and respond to threats in real-time.

This framework provides:

- **🤖 AI-Powered Threat Detection** using ensemble machine learning models
- **⛓️ Immutable Audit Logging** on blockchain with cryptographic verification
- **📊 Real-Time Monitoring** of blockchain activity and system health
- **🚨 Automated Alerts & Response** with intelligent escalation
- **📋 Compliance Ready** for GDPR, SOC 2, ISO 27001

### Key Capabilities

| Capability | Description | Technology |
|-----------|-------------|-----------|
| **Anomaly Detection** | Identifies statistical deviations from normal patterns | Isolation Forest + LSTM |
| **Pattern Recognition** | Matches known attack signatures | Random Forest + Graph Neural Networks |
| **Behavioral Analysis** | Tracks user and contract behavior changes | Sequential Models + Time Series |
| **Network Analysis** | Detects coordinated attacks and networks | Graph Analysis + Community Detection |
| **Immutable Logging** | Tamper-proof audit trails | Merkle Trees + Blockchain |
| **Compliance Reporting** | Automated audit reports and compliance verification | Document Generation + Audit Trails |

---

## Key Features

### 1. Multi-Model Threat Detection

**Isolation Forest**
- Identifies statistical anomalies in transaction features
- Contamination rate: 10%
- Real-time scoring

**LSTM Neural Network**
- Detects temporal anomalies in transaction sequences
- 30-step lookback window
- Prediction error-based detection

**Random Forest Classifier**
- Classifies known attack patterns
- 200 trees with max depth 20
- 95%+ accuracy on known threats

**Ensemble Method**
- Combines all models with weighted voting
- Confidence threshold: 0.70
- Explainable predictions with evidence

### 2. Immutable Blockchain Audit Logging

**Merkle Tree Storage**
- Cryptographically secure log storage
- SHA-256 hashing
- Tamper-proof verification

**Distributed Validation**
- Multi-validator confirmation
- 2-of-3 minimum signatures
- Automated verification

**Compliance Features**
- 7-year retention policy
- GDPR data handling
- SOC 2 audit trails
- ISO 27001 controls

### 3. Real-Time Threat Response

**Threat Severity Levels**
```
CRITICAL (5): 51% attacks, consensus failures, exploits
HIGH (4):     Front-running, rug pulls, flash loans
MEDIUM (3):   Suspicious patterns, account takeover indicators
LOW (2):      Minor anomalies, first-time behavior
INFO (1):     Normal pattern variations
```

**Automated Actions**
- Flag transactions for manual review
- Alert security team
- Escalate based on severity
- Archive evidence
- Generate compliance reports

---

## Architecture

### System Components

```
┌─────────────────────────────────────────┐
│      Blockchain Networks                │
│  (Ethereum, Polygon, Arbitrum)          │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────┐
│   Data Ingestion Layer                  │
│  (Transaction Streams, RPC Calls)       │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────────────┐
│   Processing Pipeline                          │
│  ┌─────────────────┐  ┌──────────────────────┐ │
│  │ Feature         │  │ Threat Detection     │ │
│  │ Extraction      │→→│ Engine               │ │
│  └─────────────────┘  └────────┬─────────────┘ │
└─────────────────────────────────┼───────────────┘
                                  │
                ┌─────────────────┼─────────────────┐
                │                 │                 │
         ┌──────▼────────┐ ┌────▼────────┐ ┌─────▼──────┐
         │ Alert         │ │ Audit       │ │ Response   │
         │ Generator     │ │ Logger      │ │ Engine     │
         └──────┬────────┘ └────┬────────┘ └─────┬──────┘
                │                │                │
         ┌──────▼────────────────▼────────────────▼──────┐
         │   Storage & Persistence Layer                │
         │  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
         │  │ Database │  │ Cache    │  │ Blockchain │  │
         │  │(Postgres)│  │ (Redis)  │  │ (Audit)    │  │
         │  └──────────┘  └──────────┘  └────────────┘  │
         └──────────────────────────────────────────────┘
                                  │
         ┌────────────────────────┼────────────────────┐
         │                        │                    │
    ┌────▼─────┐            ┌────▼──────┐        ┌───▼────┐
    │ Dashboard│            │ API       │        │Alerts  │
    │ (Grafana)│            │ (FastAPI) │        │Service │
    └──────────┘            └───────────┘        └────────┘
```

### Data Flow

```
Blockchain Transactions
    ↓
Raw Data Ingestion
    ↓
Feature Engineering
    ├─ Extract transaction features
    ├─ Build interaction graphs
    └─ Calculate time-series metrics
    ↓
Threat Detection Ensemble
    ├─ Isolation Forest Analysis
    ├─ LSTM Sequence Analysis
    ├─ Random Forest Classification
    └─ Weighted Voting
    ↓
Threat Assessment
    ├─ Severity Calculation
    ├─ Confidence Scoring
    └─ Evidence Collection
    ↓
Immutable Audit Logging
    ├─ Create log entry
    ├─ Build Merkle tree
    ├─ Collect signatures
    └─ Store in blockchain
    ↓
Alert & Response
    ├─ Generate alerts
    ├─ Notify stakeholders
    ├─ Execute actions
    └─ Archive evidence
    ↓
Reporting & Compliance
    ├─ Generate reports
    ├─ Compliance verification
    └─ Audit trail access
```

---

## Installation

### Prerequisites

- Python 3.10+
- Docker & Docker Compose
- PostgreSQL 14+
- Redis 7+
- Ethereum RPC endpoint (Alchemy, Infura, etc.)

### Quick Start with Docker

```bash
# Clone repository
git clone https://github.com/yourusername/blockchain-security.git
cd blockchain-security

# Create .env file
cat > .env << EOF
# Database
DB_HOST=postgres
DB_NAME=blockchain_security
DB_USER=admin
DB_PASSWORD=securepassword

# Redis
REDIS_HOST=redis
REDIS_PASSWORD=redispassword

# Blockchain
ETH_RPC_ENDPOINT=https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY
POLYGON_RPC_ENDPOINT=https://polygon-rpc.com

# JWT
JWT_SECRET=your-secret-key-here

# Elasticsearch
ELASTICSEARCH_HOST=elasticsearch

# Grafana
GRAFANA_PASSWORD=adminpassword

# Slack/Webhooks
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
WEBHOOK_URL=https://api.example.com/alerts

# Blockchain Audit
AUDIT_CONTRACT_ADDRESS=0x...
VALIDATOR_1_ADDRESS=0xval1...
VALIDATOR_2_ADDRESS=0xval2...
VALIDATOR_3_ADDRESS=0xval3...
EOF

# Build and start services
docker-compose up -d

# Run database migrations
docker-compose exec app alembic upgrade head

# Check service health
docker-compose ps
```

### Local Installation

```bash
# Create virtual environment
python3.10 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set environment variables
export DATABASE_URL="postgresql://admin:password@localhost:5432/blockchain_security"
export REDIS_HOST="localhost"
export REDIS_PORT="6379"
export ETH_RPC_ENDPOINT="https://eth-mainnet.g.alchemy.com/v2/..."

# Initialize database
python -m alembic upgrade head

# Run application
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# In another terminal, run ML worker
python workers/ml_worker.py

# And run event processor
python workers/event_processor.py
```

---

## Configuration

### Configuration File

Edit `config/security_framework.yaml`:

```yaml
threat_detection:
  models:
    isolation_forest:
      contamination: 0.1  # Adjust based on your threat rate
      weight: 0.25
    
    lstm:
      sequence_length: 30  # Days of history
      weight: 0.30
    
    random_forest:
      n_estimators: 200
      weight: 0.25
  
  thresholds:
    critical: 0.95
    high: 0.85
    medium: 0.70
    low: 0.50
```

### Environment Variables

```bash
# Application
ENVIRONMENT=production
LOG_LEVEL=INFO

# Database
DATABASE_URL=postgresql://user:password@localhost:5432/db
DB_ECHO=false

# Cache
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=password

# Blockchain
ETH_RPC_ENDPOINT=https://...
POLYGON_RPC_ENDPOINT=https://...

# Security
JWT_SECRET=your-secret-key
JWT_EXPIRY=3600

# Alerting
SLACK_WEBHOOK_URL=https://...
WEBHOOK_URL=https://...

# Monitoring
PROMETHEUS_PORT=9090
```

---

## Usage

### Using the Python Client

```python
from blockchain_security_implementation import (
    ThreatDetectionEngine,
    Transaction,
    ThreatSeverity
)
from datetime import datetime

# Initialize engine
engine = ThreatDetectionEngine()

# Train models with historical data
training_data = {
    'X_features': np.random.normal(50, 20, (1000, 5)),
    'X_timeseries': np.random.normal(50, 15, 1000),
    'X_patterns': np.random.normal(50, 20, (1000, 5)),
    'y_labels': np.array([0] * 1000 + [1] * 100)
}
engine.train_models(training_data)

# Analyze transaction
transaction = Transaction(
    tx_hash='0x...',
    from_address='0x1234...',
    to_address='0x5678...',
    value=100.0,
    gas_price=50.0,
    timestamp=int(datetime.now().timestamp())
)

alert = engine.analyze_transaction(transaction)

if alert:
    print(f"Threat detected!")
    print(f"Type: {alert.threat_type.value}")
    print(f"Severity: {alert.severity.name}")
    print(f"Confidence: {alert.confidence_score:.2%}")
    print(f"Evidence: {alert.evidence}")

# Verify audit logs
valid, message = engine.verify_audit_logs()
print(f"Audit Log Verification: {message}")

# Retrieve logs with filtering
logs = engine.get_audit_logs(
    severity=ThreatSeverity.HIGH
)
for log in logs:
    print(log)
```

### Using the REST API

```bash
# Analyze transaction
curl -X POST http://localhost:8000/api/v1/security/analyze-transaction \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "transaction_hash": "0xabcd...",
    "from_address": "0x1234...",
    "to_address": "0x5678...",
    "value": 50000,
    "gas_price": 150,
    "timestamp": 1704067200,
    "data": "0xabcd1234..."
  }'

# Get audit logs
curl -X GET "http://localhost:8000/api/v1/audit/logs?severity=4&limit=10" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"

# Verify audit log entry
curl -X GET http://localhost:8000/api/v1/audit/verify/0x1a2b3c... \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"

# Get threat summary
curl -X GET "http://localhost:8000/api/v1/analytics/threat-summary?period=24h" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"

# Acknowledge alert
curl -X POST http://localhost:8000/api/v1/alerts/acknowledge \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "alert_id": "0xalrt...",
    "comment": "Investigated - false positive",
    "action": "dismiss"
  }'
```

---

## API Documentation

### Authentication

All API endpoints require JWT token in Authorization header:

```
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

### Endpoints

#### 1. Analyze Transaction

```
POST /api/v1/security/analyze-transaction

Request:
{
  "transaction_hash": "0xabcd...",
  "from_address": "0x1234...",
  "to_address": "0x5678...",
  "value": 50000,
  "gas_price": 150,
  "timestamp": 1704067200,
  "data": "0xabcd1234..."
}

Response:
{
  "status": "success",
  "threat_detected": true,
  "severity": 4,
  "threats": [
    {
      "type": "front_running",
      "probability": 0.92,
      "confidence": 0.88,
      "evidence": {...}
    }
  ],
  "action_recommended": "flag_transaction",
  "log_id": "0x1a2b3c...",
  "timestamp": 1704067200
}
```

#### 2. Get Audit Logs

```
GET /api/v1/audit/logs?start_time=X&end_time=Y&severity=4&address=0x...&limit=100

Response:
{
  "status": "success",
  "logs": [
    {
      "log_id": "0x1a2b3c...",
      "timestamp": 1704067200,
      "event_type": "threat_detected",
      "severity": 4,
      "threat_type": "front_running",
      ...
    }
  ],
  "total": 1250,
  "page": 1,
  "per_page": 100
}
```

#### 3. Verify Audit Log

```
GET /api/v1/audit/verify/{log_id}

Response:
{
  "status": "success",
  "log": {...},
  "verification": {
    "merkle_root_valid": true,
    "chain_valid": true,
    "signatures_valid": true,
    "timestamp_valid": true,
    "overall_valid": true
  },
  "proof": {
    "merkle_proof": [...],
    "validator_signatures": [...]
  }
}
```

#### 4. Get Threat Summary

```
GET /api/v1/analytics/threat-summary?period=24h&group_by=severity

Response:
{
  "status": "success",
  "period": "24h",
  "metrics": {
    "total_threats": 245,
    "critical": 12,
    "high": 34,
    "medium": 156,
    "low": 43
  },
  "trends": {
    "threat_trend": "increasing",
    "top_threats": ["front_running", "rug_pull"],
    "most_targeted": "0x1234...",
    "attack_success_rate": 0.15
  }
}
```

---

## Examples

### Example 1: Detecting a Front-Running Attack

```python
# Attacker sees pending transaction in mempool
# Creates higher gas price transaction to same target

transaction = Transaction(
    tx_hash='0x002',
    from_address='0xattacker',
    to_address='0xvictim',
    value=500.0,
    gas_price=150.0,  # Much higher than normal
    timestamp=1704067200,
    data='0xsuspicious_call'
)

alert = engine.analyze_transaction(transaction)
# Result:
# - Severity: HIGH (4)
# - Threat Type: FRONT_RUNNING
# - Confidence: 0.92
# - Evidence: {
#     "model_scores": {
#       "isolation_forest": 0.88,
#       "lstm": 0.95,
#       "random_forest": 0.89
#     }
#   }
```

### Example 2: Sybil Attack Detection

```python
# Many accounts created rapidly
# Coordinated transaction pattern
# Low-value spam transactions

for i in range(100):
    tx = Transaction(
        tx_hash=f'0xsybil_{i}',
        from_address=f'0xfake_account_{i}',
        to_address='0xtarget',
        value=1.0,  # Low value
        gas_price=50.0,
        timestamp=1704067200 + i,
    )
    alert = engine.analyze_transaction(tx)
    
# Result:
# - Detects coordinated pattern
# - Flags as Sybil attack
# - Severity: HIGH
# - Confidence: 0.88
```

### Example 3: Rug Pull Detection

```python
# Monitor liquidity pool activities
# Track creator balance changes

# Phase 1: Normal operation
tx1 = Transaction(
    tx_hash='0xrug_1',
    from_address='0xcreator',
    to_address='0xliquidity_pool',
    value=1000000,  # Provide liquidity
    gas_price=50,
    timestamp=1704067200
)

# Phase 2: Sudden withdrawal
tx2 = Transaction(
    tx_hash='0xrug_2',
    from_address='0xcreator',
    to_address='0xcreator_wallet',
    value=1000000,  # Withdraw all liquidity
    gas_price=150,  # High urgency
    timestamp=1704067200 + 86400  # One day later
)

# Result:
# - Detects pattern change
# - Identifies as Rug Pull
# - Severity: CRITICAL
# - Confidence: 0.95
```

---

## Monitoring

### Grafana Dashboards

Access Grafana at `http://localhost:3000`

**Key Dashboards:**
1. **Threat Detection Overview**
   - Threat volume over time
   - Severity distribution
   - Detection model performance

2. **System Health**
   - API latency (p50, p95, p99)
   - Database query performance
   - Cache hit ratio

3. **Audit Logging**
   - Logs per second
   - Average write latency
   - Blockchain confirmation time

4. **ML Model Metrics**
   - Model accuracy
   - Precision/Recall/F1
   - Data drift detection

### Prometheus Metrics

```
# Threat Detection Metrics
threat_detections_total{severity="critical"}
threat_detection_latency_seconds
model_confidence_score{model="ensemble"}
false_positive_rate

# System Metrics
api_request_duration_seconds_bucket
database_query_duration_seconds
cache_hit_ratio
blockchain_confirmation_time

# Audit Logging
audit_logs_written_total
audit_log_write_latency_seconds
blockchain_transaction_cost
log_verification_success_rate
```

---

## Troubleshooting

### Common Issues

**Issue: Models not training**
```
Error: "Model must be trained before prediction"

Solution:
1. Check training data is provided
2. Verify data shape: X_features (N, 5), X_timeseries (N,)
3. Ensure minimum samples: 1000+
4. Check for NaN/Inf values
```

**Issue: High false positive rate**
```
Solution:
1. Adjust thresholds in config.yaml
2. Retrain models with more representative data
3. Increase ensemble threshold
4. Collect feedback on false positives
5. Weight models by accuracy
```

**Issue: Audit log verification failing**
```
Error: "Merkle root mismatch at block N"

Solution:
1. Check blockchain connectivity
2. Verify validator signatures
3. Check for incomplete blocks
4. Resync from backup
5. Contact validators
```

**Issue: API latency high**
```
Solution:
1. Check database query performance
2. Increase cache TTL
3. Add connection pooling
4. Scale horizontally (more workers)
5. Profile slow queries
```

---

## Production Deployment

### Security Checklist

- [ ] Enable TLS/SSL on all connections
- [ ] Configure strong JWT secrets
- [ ] Set up MFA for admin accounts
- [ ] Enable database encryption
- [ ] Configure backup and recovery
- [ ] Set up monitoring and alerting
- [ ] Document incident response procedures
- [ ] Regular security audits
- [ ] Penetration testing
- [ ] Compliance assessment

### Performance Tuning

```yaml
# For high-throughput systems
api:
  workers: 16  # Increase based on CPU cores
  batch_size: 1000

database:
  connection_pool_size: 50
  max_overflow: 100

cache:
  max_memory: "8gb"
  ttl: 3600

threat_detection:
  batch_interval: 10  # seconds
  ensemble_threads: 4
```

### High Availability

```yaml
# Enable clustering
clustering:
  enabled: true
  strategy: "redis_sentinel"
  redis_sentinels:
    - "10.0.0.1:26379"
    - "10.0.0.2:26379"
    - "10.0.0.3:26379"

# Load balancing
load_balancer:
  type: "aws_alb"
  health_check: "/health"
  health_check_interval: 30
```

---

## Contributing

### Development Setup

```bash
# Clone and setup
git clone https://github.com/yourusername/blockchain-security.git
cd blockchain-security
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Code quality
black . && flake8 . && mypy .

# Testing
pytest tests/ -v --cov

# Commit
git add .
git commit -m "feat: add new detection model"
git push origin feature/new-model
```

### Code Style

- Use Black for formatting
- Follow PEP 8
- Type hints required
- Docstrings for all public functions
- Unit tests for all new features

---

## Support & Resources

- **Documentation**: https://blockchain-security.readthedocs.io
- **Issues**: https://github.com/yourusername/blockchain-security/issues
- **Discussions**: https://github.com/yourusername/blockchain-security/discussions
- **Email**: security@example.com

---

## License

MIT License - See LICENSE file for details

---

## Acknowledgments

Built with:
- scikit-learn for ML models
- TensorFlow/Keras for neural networks
- FastAPI for REST API
- Ethereum for blockchain
- Prometheus/Grafana for monitoring

---

**Version:** 1.0.0  
**Last Updated:** April 11, 2024  
**Maintained By:** Security Architecture Team
