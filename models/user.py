from typing import TYPE_CHECKING, List, Optional
from db.base import Base
from sqlalchemy import String, Text, DateTime
from datetime import datetime, timezone
from sqlalchemy.orm import Mapped, mapped_column, relationship

if TYPE_CHECKING:
    from .strokerecord import StrokeRecord


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    password: Mapped[str] = mapped_column(String(255), nullable=False)
    public_key: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    role: Mapped[str] = mapped_column(String(20), default="patient", nullable=False)
    account_status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)
    professional_reference: Mapped[Optional[str]] = mapped_column(String(255))
    verification_status: Mapped[str] = mapped_column(String(20), default="unverified", nullable=False)
    verified_by: Mapped[Optional[int]] = mapped_column(nullable=True)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

    # Relasi one-to-many ke StrokeRecord
    records: Mapped[List["StrokeRecord"]] = relationship(
        "StrokeRecord", back_populates="user", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username}>"
