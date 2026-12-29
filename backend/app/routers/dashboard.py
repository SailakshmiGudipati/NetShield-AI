from fastapi import APIRouter, Depends

from ..dependencies import CurrentUser, get_db, require_permissions
from ..services import dashboard_service

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

VIEW = require_permissions("dashboard.view")


@router.get("/stats")
def stats(user: CurrentUser = Depends(VIEW), conn=Depends(get_db)):
    # Data scoping (administrator = all, team_lead = owned teams, others = self)
    # remains in dashboard_service.get_stats and is unchanged.
    return dashboard_service.get_stats(conn, user)
