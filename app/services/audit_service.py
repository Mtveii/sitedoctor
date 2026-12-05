from typing import Optional, Dict, Any

class AuditService:
    async def create_audit(self, user_id: int, url: str) -> Dict[str, Any]:
        return {"user_id": user_id, "url": url, "status": "created"}

    async def get_latest_for_user(self, user_id: int) -> Optional[Dict[str, Any]]:
        return None
