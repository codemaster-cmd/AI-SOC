"""
MongoDB Database Connection Manager
-----------------------------------
Handles connection lifecycle, environment configuration, connection pooling,
and graceful error handling for MongoDB.
"""

import os
import time
from dotenv import load_dotenv
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.database import Database
from pymongo.collection import Collection
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
from typing import Optional
from src.common.logger import get_logger

logger = get_logger("MongoDBConnection")

# Load environment variables from .env file
load_dotenv()

class MongoDBManager:
    """Singleton MongoDB connection manager with resilient error handling."""
    
    COLLECTIONS = {
        "INCIDENTS": "incidents",
        "ASSETS": "assets",
        "FEEDBACK": "analyst_feedback",
        "AUDIT_LOGS": "audit_logs",
        "USERS": "users"
    }

    def __init__(self):
        self.uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
        self.db_name = os.getenv("MONGODB_DB_NAME", "ai_soc_db")
        self.client: Optional[MongoClient] = None
        self.db: Optional[Database] = None
        self._is_connected: bool = False
        self._last_failure_time: float = 0.0
        self._reconnect_cooldown_seconds: float = float(os.getenv("MONGO_RECONNECT_COOLDOWN", "2.0"))

    def connect(self, force: bool = False) -> bool:
        """Establishes connection to MongoDB and validates with ping."""
        if self._is_connected and self.db is not None:
            return True

        now = time.time()
        if not force and (now - self._last_failure_time) < self._reconnect_cooldown_seconds:
            return False

        try:
            logger.info(f"Connecting to MongoDB database '{self.db_name}'...")
            self.client = MongoClient(
                self.uri,
                serverSelectionTimeoutMS=1000,
                connectTimeoutMS=1000,
                maxPoolSize=50
            )
            # Verify connectivity
            self.client.admin.command("ping")
            self.db = self.client[self.db_name]
            self._is_connected = True
            logger.info("Successfully connected to MongoDB.")
            self._ensure_indexes()
            return True
        except (ConnectionFailure, ServerSelectionTimeoutError) as e:
            self._is_connected = False
            self._last_failure_time = time.time()
            logger.warning(f"Could not connect to MongoDB ({e}). Running in offline/degraded database mode.")
            return False
        except Exception as e:
            self._is_connected = False
            self._last_failure_time = time.time()
            logger.error(f"Unexpected error connecting to MongoDB: {e}")
            return False

    def _ensure_indexes(self):
        """Creates required collection indexes for optimal query performance."""
        if not self._is_connected or self.db is None:
            return

        try:
            # 1. Incidents indexes
            incidents_col = self.db[self.COLLECTIONS["INCIDENTS"]]
            incidents_col.create_index([("incident_id", ASCENDING)], unique=True)
            incidents_col.create_index([("timestamp", DESCENDING)])
            incidents_col.create_index([("approval_status", ASCENDING)])
            incidents_col.create_index([("severity", ASCENDING)])

            # 2. Assets indexes
            assets_col = self.db[self.COLLECTIONS["ASSETS"]]
            assets_col.create_index([("ip_address", ASCENDING)], unique=True)

            # 3. Analyst Feedback indexes
            feedback_col = self.db[self.COLLECTIONS["FEEDBACK"]]
            feedback_col.create_index([("incident_id", ASCENDING)])
            feedback_col.create_index([("created_at", DESCENDING)])

            # 4. Audit Logs indexes
            audit_col = self.db[self.COLLECTIONS["AUDIT_LOGS"]]
            audit_col.create_index([("timestamp", DESCENDING)])
            audit_col.create_index([("incident_id", ASCENDING), ("timestamp", ASCENDING)])
            audit_col.create_index([("event_type", ASCENDING)])
            audit_col.create_index([("action", ASCENDING)])

            # 5. Users indexes
            users_col = self.db[self.COLLECTIONS["USERS"]]
            users_col.create_index([("username", ASCENDING)], unique=True)

            logger.info("Verified MongoDB indexes for MVP collections (incidents, assets, feedback, audit_logs, users).")
        except Exception as e:
            logger.warning(f"Index creation encountered an error: {e}")

    def get_database(self) -> Optional[Database]:
        if not self._is_connected or self.db is None:
            # Try reconnecting
            if not self.connect():
                return None
        return self.db

    def get_collection(self, collection_name: str) -> Optional[Collection]:
        database = self.get_database()
        if database is not None:
            return database[collection_name]
        return None

    def is_connected(self) -> bool:
        if not self._is_connected or self.client is None:
            return False
        try:
            self.client.admin.command("ping")
            return True
        except Exception:
            self._is_connected = False
            return False

    def close(self):
        """Closes the MongoDB connection pool cleanly."""
        if self.client:
            self.client.close()
            self._is_connected = False
            logger.info("MongoDB connection closed.")

# Global singleton connection manager
db_manager = MongoDBManager()
