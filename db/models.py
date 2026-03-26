from datetime import datetime
from typing import Optional
from sqlalchemy import ForeignKey, JSON, String, Boolean, DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Customer(Base):
    __tablename__ = "customers"

    id:         Mapped[int]      = mapped_column(primary_key=True)
    email:      Mapped[str]      = mapped_column(String(255), unique=True)
    api_key:    Mapped[str]      = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    domains: Mapped[list["Domain"]] = relationship(back_populates="customer")


class Domain(Base):
    __tablename__ = "domains"

    id:           Mapped[int]            = mapped_column(primary_key=True)
    customer_id:  Mapped[int]            = mapped_column(ForeignKey("customers.id"))
    hostname:     Mapped[str]            = mapped_column(String(255), unique=True)
    verified:     Mapped[bool]           = mapped_column(Boolean, default=False)
    verify_token: Mapped[str]            = mapped_column(String(64))
    verified_at:  Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at:   Mapped[datetime]       = mapped_column(DateTime, server_default=func.now())

    customer:  Mapped["Customer"]       = relationship(back_populates="domains")
    findings:  Mapped[list["Finding"]]  = relationship(back_populates="domain")
    scan_jobs: Mapped[list["ScanJob"]]  = relationship(back_populates="domain")


class Finding(Base):
    __tablename__ = "findings"

    id:          Mapped[int]      = mapped_column(primary_key=True)
    domain_id:   Mapped[int]      = mapped_column(ForeignKey("domains.id"))
    scanner:     Mapped[str]      = mapped_column(String(50))
    title:       Mapped[str]      = mapped_column(String(255))
    severity:    Mapped[str]      = mapped_column(String(20))
    description: Mapped[str]      = mapped_column(String(2000))
    evidence:    Mapped[dict]     = mapped_column(JSON)
    resolved:    Mapped[bool]     = mapped_column(Boolean, default=False)
    created_at:  Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    domain: Mapped["Domain"] = relationship(back_populates="findings")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id:           Mapped[int]            = mapped_column(primary_key=True)
    domain_id:    Mapped[int]            = mapped_column(ForeignKey("domains.id"))
    scanner:      Mapped[str]            = mapped_column(String(50))
    status:       Mapped[str]            = mapped_column(String(20), default="pending")
    enqueued_at:  Mapped[datetime]       = mapped_column(DateTime, server_default=func.now())
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    error:        Mapped[Optional[str]]  = mapped_column(String(500), nullable=True)

    domain: Mapped["Domain"] = relationship(back_populates="scan_jobs")
