"""
Configuration management for the Agentic Honeypot system.
Loads settings from environment variables with sensible defaults.
"""

import os
import logging
from typing import Optional
from pydantic_settings import BaseSettings
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # OpenAI Configuration
    openai_api_key: str = ""
    openai_model: str = "gpt-3.5-turbo"  # Default to cheaper model
    
    # API Security
    api_secret_key: str = "default-secret-key-change-me"
    
    # GUVI Callback
    guvi_callback_url: str = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
    
    # Logging
    log_level: str = "INFO"
    debug: bool = False
    
    # Session Settings
    min_messages_for_callback: int = 5  # Minimum messages before considering callback
    max_messages_for_callback: int = 20  # Force callback after this many messages
    
    class Config:
        env_file = ".env"
        case_sensitive = False


# Global settings instance
settings = Settings()



def setup_logging() -> logging.Logger:
    """
    Configure application-wide logging.
    Returns the root logger for the application.
    """
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    # Create logs directory if it doesn't exist
    os.makedirs("logs", exist_ok=True)
    
    # Configure root logger
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format=log_format,
        handlers=[
            logging.StreamHandler(),  # Console output
            logging.FileHandler("logs/honeypot.log", encoding="utf-8")  # File output
        ]
    )
    
    # Create application logger
    logger = logging.getLogger("honeypot")
    logger.setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
    
    return logger


# Initialize logger
logger = setup_logging()
