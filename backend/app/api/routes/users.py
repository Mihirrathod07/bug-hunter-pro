from fastapi import APIRouter, Depends

from app.core.security import get_current_user
from app.models.all_models import User
from app.models.schemas import UserPublic

router = APIRouter()


@router.get("/me", response_model=UserPublic)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user
