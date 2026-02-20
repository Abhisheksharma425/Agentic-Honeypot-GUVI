"""
API Authentication Middleware

Validates x-api-key header for API requests.
"""

from fastapi import Request, HTTPException, Security
from fastapi.security import APIKeyHeader

from config import settings, logger


# Define the API key header
api_key_header = APIKeyHeader(name="x-api-key", auto_error=False)


async def verify_api_key(api_key: str = Security(api_key_header)) -> str:
    """
    Verify the API key from the request header.
    
    Args:
        api_key: The API key from x-api-key header
        
    Returns:
        The validated API key
        
    Raises:
        HTTPException: If API key is missing or invalid
    """
    if api_key is None:
        logger.warning("API request without x-api-key header")
        raise HTTPException(
            status_code=401,
            detail="Missing API key. Please provide x-api-key header."
        )
    
    if api_key != settings.api_secret_key:
        logger.warning(f"Invalid API key attempt: {api_key[:8]}...")
        raise HTTPException(
            status_code=401,
            detail="Invalid API key."
        )
    
    logger.debug("API key validated successfully")
    return api_key
