"""
AI-Driven Security Framework for Blockchain
Threat Detection and Immutable Audit Logging System

This module implements:
1. Multi-model threat detection using ML
2. Immutable blockchain-based audit logging
3. Real-time monitoring and alerting
4. Automated response mechanism
"""

import asyncio
import json
import hashlib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum
from abc import ABC, abstractmethod

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import tensorflow as tf
from tensorflow import keras

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ============================================================================
# ENUMS AND DATA CLASSES
# ============================================================================

class ThreatSeverity(Enum):
    """Threat severity levels"""
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


class ThreatType(Enum):
    """Types of threats detected"""
    DOUBLE_SPEND = "double_spend"
    FRONT_RUNNING = "front_running"
    SYBIL_ATTACK = "sybil_attack"
    RUG_PULL = "rug_pull"
    FLASH_LOAN = "flash_loan"
    CONSENSUS_FAILURE = "consensus_failure"
    SMART_CONTRACT_EXPLOIT = "smart_contract_exploit"
    UNUSUAL_PATTERN = "unusual_pattern"
    NETWORK_ANOMALY = "network_anomaly"
    UNAUTHORIZED_ACTION = "unauthorized_action"


@dataclass
class Transaction:
    """Blockchain transaction"""
    tx_hash: str
    from_address: str
    to_address: str
    value: float
    gas_price: float
    timestamp: int
    data: str = ""
    success: bool = True
    block_number: int = 0


@dataclass
class ThreatAlert:
    """Threat detection alert"""
    alert_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    source_address: str
    confidence_score: float
    evidence: Dict[str, Any]
    timestamp: int
    transaction_hash: str = ""
    detection_model: str = ""
    recommended_action: str = ""


@dataclass
class AuditLogEntry:
    """Immutable audit log entry"""
    log_id: str
    timestamp: int
    event_type: str
    severity: ThreatSeverity
    threat_type: Optional[ThreatType]
    source_address: str
    transaction_hash: str
    detection_model: str
    confidence_score: float
    evidence: Dict[str, Any]
    action_taken: str
    actor: str
    status: str
    hash_previous: str
    merkle_root: str
    validator_signatures: List[str]


# ============================================================================
# MACHINE LEARNING MODELS
# ============================================================================

class AnomalyDetector:
    """Isolation Forest-based anomaly detection"""
    
    def __init__(self, contamination: float = 0.1):
        self.contamination = contamination
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=100,
            random_state=42
        )
        self.scaler = StandardScaler()
        self.is_trained = False
        
    def train(self, data: np.ndarray) -> None:
        """Train the anomaly detector"""
        try:
            normalized_data = self.scaler.fit_transform(data)
            self.model.fit(normalized_data)
            self.is_trained = True
            logger.info("Anomaly detector trained successfully")
        except Exception as e:
            logger.error(f"Error training anomaly detector: {e}")
            raise
    
    def predict(self, data: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Predict anomalies and scores"""
        if not self.is_trained:
            raise ValueError("Model must be trained before prediction")
        
        normalized_data = self.scaler.transform(data)
        predictions = self.model.predict(normalized_data)
        scores = self.model.score_samples(normalized_data)
        
        # Normalize scores to [0, 1]
        normalized_scores = 1 / (1 + np.exp(-scores))
        return predictions, normalized_scores


class LSTMSequenceAnalyzer:
    """LSTM-based temporal anomaly detection"""
    
    def __init__(self, sequence_length: int = 30, hidden_units: int = 128):
        self.sequence_length = sequence_length
        self.hidden_units = hidden_units
        self.model = self._build_model()
        self.scaler = StandardScaler()
        self.is_trained = False
        
    def _build_model(self) -> keras.Model:
        """Build LSTM model architecture"""
        model = keras.Sequential([
            keras.layers.LSTM(
                self.hidden_units,
                input_shape=(self.sequence_length, 1),
                return_sequences=True,
                dropout=0.2
            ),
            keras.layers.LSTM(
                self.hidden_units // 2,
                return_sequences=False,
                dropout=0.2
            ),
            keras.layers.Dense(32, activation='relu'),
            keras.layers.Dropout(0.2),
            keras.layers.Dense(1, activation='sigmoid')
        ])
        
        model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=0.001),
            loss='mse',
            metrics=['mae']
        )
        
        return model
    
    def train(self, data: np.ndarray, epochs: int = 50, batch_size: int = 32) -> None:
        """Train LSTM model"""
        try:
            # Prepare sequences
            normalized_data = self.scaler.fit_transform(data.reshape(-1, 1))
            
            sequences = []
            for i in range(len(normalized_data) - self.sequence_length):
                seq = normalized_data[i:i + self.sequence_length]
                sequences.append(seq)
            
            X = np.array(sequences)
            
            # Train model
            self.model.fit(
                X, X,
                epochs=epochs,
                batch_size=batch_size,
                validation_split=0.2,
                verbose=0
            )
            
            self.is_trained = True
            logger.info("LSTM model trained successfully")
        except Exception as e:
            logger.error(f"Error training LSTM model: {e}")
            raise
    
    def predict(self, data: np.ndarray) -> np.ndarray:
        """Predict reconstruction errors (anomaly scores)"""
        if not self.is_trained:
            raise ValueError("Model must be trained before prediction")
        
        normalized_data = self.scaler.transform(data.reshape(-1, 1))
        sequences = []
        
        for i in range(len(normalized_data) - self.sequence_length):
            seq = normalized_data[i:i + self.sequence_length]
            sequences.append(seq)
        
        X = np.array(sequences)
        predictions = self.model.predict(X, verbose=0)
        errors = np.abs(X[:, -1, 0] - predictions[:, 0])
        
        # Normalize to [0, 1]
        min_err = np.min(errors)
        max_err = np.max(errors)
        normalized_errors = (errors - min_err) / (max_err - min_err + 1e-6)
        
        return normalized_errors


class PatternClassifier:
    """Random Forest-based attack pattern classification"""
    
    def __init__(self, n_estimators: int = 200, max_depth: int = 20):
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            random_state=42
        )
        self.scaler = StandardScaler()
        self.classes = [tt.value for tt in ThreatType]
        self.is_trained = False
        
    def train(self, X: np.ndarray, y: np.ndarray) -> None:
        """Train pattern classifier"""
        try:
            X_normalized = self.scaler.fit_transform(X)
            self.model.fit(X_normalized, y)
            self.is_trained = True
            logger.info("Pattern classifier trained successfully")
        except Exception as e:
            logger.error(f"Error training pattern classifier: {e}")
            raise
    
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Predict attack pattern probabilities"""
        if not self.is_trained:
            raise ValueError("Model must be trained before prediction")
        
        X_normalized = self.scaler.transform(X)
        return self.model.predict_proba(X_normalized)


class EnsembleDetector:
    """Ensemble of multiple detection models"""
    
    def __init__(self):
        self.anomaly_detector = AnomalyDetector(contamination=0.1)
        self.lstm_analyzer = LSTMSequenceAnalyzer()
        self.pattern_classifier = PatternClassifier()
        
        # Model weights
        self.weights = {
            'isolation_forest': 0.25,
            'lstm': 0.30,
            'random_forest': 0.25,
            'graph_neural': 0.20  # Would require graph data
        }
    
    def train(self, training_data: Dict[str, Any]) -> None:
        """Train all ensemble models"""
        try:
            logger.info("Training ensemble detector models")
            
            # Train anomaly detector
            X_anomaly = training_data.get('X_features', np.array([]))
            if len(X_anomaly) > 0:
                self.anomaly_detector.train(X_anomaly)
            
            # Train LSTM
            X_timeseries = training_data.get('X_timeseries', np.array([]))
            if len(X_timeseries) > 0:
                self.lstm_analyzer.train(X_timeseries)
            
            # Train pattern classifier
            X_patterns = training_data.get('X_patterns', np.array([]))
            y_labels = training_data.get('y_labels', np.array([]))
            if len(X_patterns) > 0 and len(y_labels) > 0:
                self.pattern_classifier.train(X_patterns, y_labels)
            
            logger.info("Ensemble detector training completed")
        except Exception as e:
            logger.error(f"Error training ensemble: {e}")
            raise
    
    def detect(self, transaction_features: Dict[str, float]) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Detect threats using ensemble voting
        
        Returns:
            (threat_detected, confidence_score, evidence)
        """
        scores = {}
        evidence = {}
        
        # Isolation Forest score
        try:
            iso_data = np.array([[
                transaction_features.get('amount', 0),
                transaction_features.get('gas_price', 0),
                transaction_features.get('frequency', 0),
                transaction_features.get('address_age', 0),
                transaction_features.get('interaction_diversity', 0)
            ]])
            _, iso_scores = self.anomaly_detector.predict(iso_data)
            scores['isolation_forest'] = iso_scores[0]
        except Exception as e:
            logger.warning(f"Isolation forest prediction failed: {e}")
            scores['isolation_forest'] = 0.5
        
        # LSTM score
        try:
            lstm_data = np.array([transaction_features.get('timeseries_values', [0])])
            lstm_scores = self.lstm_analyzer.predict(lstm_data)
            scores['lstm'] = lstm_scores[0] if len(lstm_scores) > 0 else 0.5
        except Exception as e:
            logger.warning(f"LSTM prediction failed: {e}")
            scores['lstm'] = 0.5
        
        # Random Forest score
        try:
            rf_data = np.array([[
                transaction_features.get('value_velocity', 0),
                transaction_features.get('entropy_destinations', 0),
                transaction_features.get('concentration_risk', 0),
                transaction_features.get('recursive_depth', 0),
                transaction_features.get('temporal_regularity', 0)
            ]])
            rf_proba = self.pattern_classifier.predict_proba(rf_data)
            scores['random_forest'] = np.max(rf_proba[0])
        except Exception as e:
            logger.warning(f"Random forest prediction failed: {e}")
            scores['random_forest'] = 0.5
        
        evidence['model_scores'] = scores
        
        # Weighted ensemble score
        ensemble_score = (
            scores.get('isolation_forest', 0) * self.weights['isolation_forest'] +
            scores.get('lstm', 0) * self.weights['lstm'] +
            scores.get('random_forest', 0) * self.weights['random_forest']
        ) / (self.weights['isolation_forest'] + self.weights['lstm'] + self.weights['random_forest'])
        
        # Threat detected if ensemble score > 0.70
        threat_detected = ensemble_score > 0.70
        
        return threat_detected, ensemble_score, evidence


# ============================================================================
# IMMUTABLE AUDIT LOGGING
# ============================================================================

class MerkleTree:
    """Merkle tree for cryptographic log verification"""
    
    @staticmethod
    def hash_leaf(data: str) -> str:
        """Hash a leaf node"""
        return hashlib.sha256(data.encode()).hexdigest()
    
    @staticmethod
    def hash_pair(left: str, right: str) -> str:
        """Hash two nodes"""
        combined = left + right
        return hashlib.sha256(combined.encode()).hexdigest()
    
    @staticmethod
    def build_tree(leaves: List[str]) -> Tuple[str, Dict[str, Any]]:
        """Build Merkle tree and return root"""
        if not leaves:
            return "", {}
        
        if len(leaves) == 1:
            return MerkleTree.hash_leaf(leaves[0]), {}
        
        # Build tree bottom-up
        current_level = [MerkleTree.hash_leaf(leaf) for leaf in leaves]
        tree = {'leaves': current_level}
        
        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    parent = MerkleTree.hash_pair(
                        current_level[i],
                        current_level[i + 1]
                    )
                else:
                    parent = current_level[i]
                next_level.append(parent)
            
            current_level = next_level
            tree[f'level_{len(tree) // 2}'] = current_level
        
        return current_level[0], tree


class BlockchainAuditLog:
    """Immutable blockchain-based audit log"""
    
    def __init__(self, validators: Optional[List[str]] = None):
        self.validators = validators or ["validator_1", "validator_2", "validator_3"]
        self.chain: List[Dict[str, Any]] = []
        self.pending_logs: List[str] = []
        
    def add_log_entry(self, entry: AuditLogEntry) -> str:
        """Add entry to audit log"""
        try:
            entry_json = json.dumps(asdict(entry), default=str)
            self.pending_logs.append(entry_json)
            logger.info(f"Log entry added: {entry.log_id}")
            return entry.log_id
        except Exception as e:
            logger.error(f"Error adding log entry: {e}")
            raise
    
    def create_block(self, block_number: int) -> Dict[str, Any]:
        """Create a new block with pending logs"""
        if not self.pending_logs:
            raise ValueError("No pending logs to create block")
        
        try:
            # Build Merkle tree
            merkle_root, tree = MerkleTree.build_tree(self.pending_logs)
            
            # Create block
            block = {
                'block_number': block_number,
                'timestamp': int(datetime.now().timestamp()),
                'entries': self.pending_logs.copy(),
                'merkle_root': merkle_root,
                'merkle_tree': tree,
                'previous_hash': self.chain[-1]['block_hash'] if self.chain else '0' * 64,
                'validator': self.validators[block_number % len(self.validators)],
                'signatures': self._sign_block(merkle_root),
                'block_hash': self._calculate_block_hash(block_number, merkle_root)
            }
            
            self.chain.append(block)
            self.pending_logs.clear()
            
            logger.info(f"Block created: {block['block_hash']}")
            return block
        except Exception as e:
            logger.error(f"Error creating block: {e}")
            raise
    
    def _calculate_block_hash(self, block_number: int, merkle_root: str) -> str:
        """Calculate block hash"""
        data = f"{block_number}{merkle_root}{int(datetime.now().timestamp())}"
        return hashlib.sha256(data.encode()).hexdigest()
    
    def _sign_block(self, merkle_root: str) -> List[str]:
        """Simulate validator signatures"""
        signatures = []
        for validator in self.validators[:2]:  # At least 2/3 validators sign
            sig_data = f"{merkle_root}{validator}"
            signature = hashlib.sha256(sig_data.encode()).hexdigest()
            signatures.append(signature)
        return signatures
    
    def verify_chain(self) -> Tuple[bool, str]:
        """Verify entire blockchain integrity"""
        try:
            for i, block in enumerate(self.chain):
                # Verify Merkle root
                reconstructed_root, _ = MerkleTree.build_tree(block['entries'])
                if reconstructed_root != block['merkle_root']:
                    return False, f"Merkle root mismatch at block {i}"
                
                # Verify chain continuity
                if i > 0:
                    prev_hash = self.chain[i - 1]['block_hash']
                    if block['previous_hash'] != prev_hash:
                        return False, f"Chain broken at block {i}"
                
                # Verify signatures
                if len(block['signatures']) < 2:
                    return False, f"Insufficient signatures at block {i}"
            
            return True, "Chain verified"
        except Exception as e:
            logger.error(f"Error verifying chain: {e}")
            return False, str(e)


# ============================================================================
# THREAT DETECTION ENGINE
# ============================================================================

class ThreatDetectionEngine:
    """Main threat detection engine"""
    
    def __init__(self):
        self.ensemble = EnsembleDetector()
        self.audit_log = BlockchainAuditLog()
        self.alerts: Dict[str, ThreatAlert] = {}
        self.transaction_history: List[Transaction] = []
        
    def train_models(self, training_data: Dict[str, Any]) -> None:
        """Train detection models"""
        self.ensemble.train(training_data)
    
    def analyze_transaction(
        self,
        transaction: Transaction
    ) -> Optional[ThreatAlert]:
        """
        Analyze transaction for threats
        
        Returns alert if threat detected, None otherwise
        """
        try:
            # Extract features
            features = self._extract_features(transaction)
            
            # Detect threats
            threat_detected, confidence, evidence = self.ensemble.detect(features)
            
            if threat_detected:
                alert = self._create_alert(transaction, confidence, evidence)
                self.alerts[alert.alert_id] = alert
                
                # Log to immutable audit
                self._log_threat(alert)
                
                logger.warning(
                    f"Threat detected in tx {transaction.tx_hash}: "
                    f"confidence={confidence:.2f}"
                )
                
                return alert
            
            return None
        except Exception as e:
            logger.error(f"Error analyzing transaction: {e}")
            return None
    
    def _extract_features(self, transaction: Transaction) -> Dict[str, float]:
        """Extract features from transaction"""
        return {
            'amount': transaction.value,
            'gas_price': transaction.gas_price,
            'frequency': len([t for t in self.transaction_history 
                            if t.from_address == transaction.from_address]),
            'address_age': int(datetime.now().timestamp()) - transaction.timestamp,
            'interaction_diversity': len(set(t.to_address 
                                           for t in self.transaction_history
                                           if t.from_address == transaction.from_address)),
            'timeseries_values': [t.value for t in self.transaction_history[-30:]],
            'value_velocity': sum([t.value for t in self.transaction_history 
                                  if int(datetime.now().timestamp()) - t.timestamp < 3600]),
            'entropy_destinations': self._calculate_entropy(
                [t.to_address for t in self.transaction_history 
                 if t.from_address == transaction.from_address]
            ),
            'concentration_risk': self._calculate_concentration(transaction),
            'recursive_depth': self._calculate_recursive_depth(transaction),
            'temporal_regularity': self._calculate_temporal_regularity(transaction)
        }
    
    def _calculate_entropy(self, values: List[str]) -> float:
        """Calculate Shannon entropy"""
        if not values:
            return 0.0
        
        from collections import Counter
        counts = Counter(values)
        total = len(values)
        entropy = -sum((count / total) * np.log2(count / total + 1e-10) 
                      for count in counts.values())
        return entropy / np.log2(len(counts) + 1) if counts else 0.0
    
    def _calculate_concentration(self, transaction: Transaction) -> float:
        """Calculate value concentration risk"""
        recent_values = [t.value for t in self.transaction_history[-100:] 
                        if t.from_address == transaction.from_address]
        if not recent_values:
            return 0.0
        
        return transaction.value / (sum(recent_values) + 1e-10)
    
    def _calculate_recursive_depth(self, transaction: Transaction) -> float:
        """Calculate recursive call depth"""
        # Simplified version - would track actual recursive calls
        return float(transaction.data.count('0x') if transaction.data else 0) / 10
    
    def _calculate_temporal_regularity(self, transaction: Transaction) -> float:
        """Calculate temporal regularity score"""
        if len(self.transaction_history) < 2:
            return 0.0
        
        recent_txs = [t for t in self.transaction_history[-50:] 
                     if t.from_address == transaction.from_address]
        if len(recent_txs) < 2:
            return 0.0
        
        intervals = [recent_txs[i].timestamp - recent_txs[i-1].timestamp 
                    for i in range(1, len(recent_txs))]
        if not intervals:
            return 0.0
        
        return 1.0 - (np.std(intervals) / (np.mean(intervals) + 1e-10))
    
    def _create_alert(
        self,
        transaction: Transaction,
        confidence: float,
        evidence: Dict[str, Any]
    ) -> ThreatAlert:
        """Create threat alert"""
        alert_id = hashlib.sha256(
            f"{transaction.tx_hash}{datetime.now().timestamp()}".encode()
        ).hexdigest()[:16]
        
        # Determine threat type and severity
        threat_type = ThreatType.UNUSUAL_PATTERN
        if confidence > 0.9:
            threat_type = ThreatType.FRONT_RUNNING
        elif confidence > 0.85:
            threat_type = ThreatType.SYBIL_ATTACK
        elif confidence > 0.80:
            threat_type = ThreatType.NETWORK_ANOMALY
        
        severity = ThreatSeverity.CRITICAL if confidence > 0.95 else ThreatSeverity.HIGH
        
        return ThreatAlert(
            alert_id=alert_id,
            threat_type=threat_type,
            severity=severity,
            source_address=transaction.from_address,
            confidence_score=confidence,
            evidence=evidence,
            timestamp=int(datetime.now().timestamp()),
            transaction_hash=transaction.tx_hash,
            detection_model='ensemble',
            recommended_action='flag_transaction'
        )
    
    def _log_threat(self, alert: ThreatAlert) -> None:
        """Log threat to immutable audit log"""
        try:
            entry = AuditLogEntry(
                log_id=alert.alert_id,
                timestamp=alert.timestamp,
                event_type='threat_detected',
                severity=alert.severity,
                threat_type=alert.threat_type,
                source_address=alert.source_address,
                transaction_hash=alert.transaction_hash,
                detection_model=alert.detection_model,
                confidence_score=alert.confidence_score,
                evidence=alert.evidence,
                action_taken=alert.recommended_action,
                actor='security_system',
                status='logged',
                hash_previous='0' * 64,
                merkle_root='',
                validator_signatures=[]
            )
            
            self.audit_log.add_log_entry(entry)
            
            # Create block every 10 logs
            if len(self.audit_log.pending_logs) >= 10:
                block_number = len(self.audit_log.chain)
                self.audit_log.create_block(block_number)
                
        except Exception as e:
            logger.error(f"Error logging threat: {e}")
    
    def verify_audit_logs(self) -> Tuple[bool, str]:
        """Verify integrity of audit logs"""
        return self.audit_log.verify_chain()
    
    def get_audit_logs(
        self,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        severity: Optional[ThreatSeverity] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve audit logs with filtering"""
        logs = []
        
        for block in self.audit_log.chain:
            for entry_json in block['entries']:
                entry = json.loads(entry_json)
                
                # Apply filters
                if start_time and entry['timestamp'] < start_time:
                    continue
                if end_time and entry['timestamp'] > end_time:
                    continue
                if severity and entry['severity'] != severity.value:
                    continue
                
                logs.append(entry)
        
        return sorted(logs, key=lambda x: x['timestamp'], reverse=True)


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

def example_usage():
    """Demonstrate the threat detection system"""
    
    logger.info("=== AI-Driven Blockchain Security Framework Demo ===\n")
    
    # Initialize engine
    engine = ThreatDetectionEngine()
    
    # Create sample training data
    logger.info("1. Training models...")
    np.random.seed(42)
    
    # Normal transactions
    normal_data = np.random.normal(50, 20, (1000, 5))
    
    # Anomalous transactions
    anomaly_data = np.random.normal(200, 100, (100, 5))
    
    # Combine
    training_features = np.vstack([normal_data, anomaly_data])
    training_data = {
        'X_features': training_features,
        'X_timeseries': np.random.normal(50, 15, 1000),
        'X_patterns': training_features,
        'y_labels': np.array([0] * 1000 + [1] * 100)
    }
    
    engine.train_models(training_data)
    logger.info("✓ Models trained\n")
    
    # Create sample transactions
    logger.info("2. Analyzing transactions...")
    
    transactions = [
        Transaction(
            tx_hash='0x001',
            from_address='0xuser1',
            to_address='0xcontract1',
            value=50.0,
            gas_price=50.0,
            timestamp=int(datetime.now().timestamp()),
            success=True
        ),
        Transaction(
            tx_hash='0x002',
            from_address='0xattacker1',
            to_address='0xvictim1',
            value=500.0,
            gas_price=150.0,  # High gas price (suspicious)
            timestamp=int(datetime.now().timestamp()),
            success=True,
            data='0xsuspicious_contract_call'
        ),
        Transaction(
            tx_hash='0x003',
            from_address='0xuser2',
            to_address='0xcontract2',
            value=75.0,
            gas_price=60.0,
            timestamp=int(datetime.now().timestamp()),
            success=True
        ),
    ]
    
    alerts_generated = 0
    for tx in transactions:
        engine.transaction_history.append(tx)
        alert = engine.analyze_transaction(tx)
        
        if alert:
            logger.info(f"⚠ THREAT DETECTED:")
            logger.info(f"  Alert ID: {alert.alert_id}")
            logger.info(f"  Type: {alert.threat_type.value}")
            logger.info(f"  Severity: {alert.severity.name}")
            logger.info(f"  Confidence: {alert.confidence_score:.2%}")
            logger.info(f"  Recommended Action: {alert.recommended_action}\n")
            alerts_generated += 1
        else:
            logger.info(f"✓ Transaction {tx.tx_hash} normal\n")
    
    # Verify audit logs
    logger.info("3. Verifying immutable audit logs...")
    
    if engine.audit_log.chain:
        # Create final block
        if engine.audit_log.pending_logs:
            block_number = len(engine.audit_log.chain)
            engine.audit_log.create_block(block_number)
        
        valid, message = engine.verify_audit_logs()
        logger.info(f"Chain Verification: {message}\n")
        
        # Get and display logs
        logs = engine.get_audit_logs()
        logger.info(f"Audit Logs ({len(logs)} total):")
        for log in logs[:3]:  # Display first 3
            logger.info(f"  - {log['event_type']}: {log['threat_type']} "
                       f"(confidence: {log['confidence_score']:.2%})")
    
    logger.info(f"\n=== Summary ===")
    logger.info(f"Transactions analyzed: {len(transactions)}")
    logger.info(f"Threats detected: {alerts_generated}")
    logger.info(f"Audit log blocks: {len(engine.audit_log.chain)}")


if __name__ == "__main__":
    example_usage()
