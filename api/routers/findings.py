from datetime import datetime
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from db.session import AsyncSessionLocal
from db.models import Finding, Domain

router = APIRouter()


class FindingResponse(BaseModel):
    id:          int
    domain_id:   int
    scanner:     str
    title:       str
    severity:    str
    description: str
    evidence:    dict
    resolved:    bool
    created_at:  datetime

    class Config:
        from_attributes = True


@router.get("/{domain_id}", response_model=list[FindingResponse])
async def get_findings(domain_id: int, resolved: bool = False):
    """Get all findings for a domain."""
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")

        result = await session.scalars(
            select(Finding).where(
                Finding.domain_id == domain_id,
                Finding.resolved  == resolved,
            ).order_by(Finding.severity, Finding.created_at.desc())
        )
        return result.all()


@router.get("/{domain_id}/summary")
async def get_findings_summary(domain_id: int):
    """Get a summary of findings grouped by severity."""
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")

        result = await session.scalars(
            select(Finding).where(
                Finding.domain_id == domain_id,
                Finding.resolved  == False,
            )
        )
        findings = result.all()

        summary = {
            "domain":   domain.hostname,
            "total":    len(findings),
            "critical": sum(1 for f in findings if f.severity == "critical"),
            "high":     sum(1 for f in findings if f.severity == "high"),
            "medium":   sum(1 for f in findings if f.severity == "medium"),
            "low":      sum(1 for f in findings if f.severity == "low"),
            "info":     sum(1 for f in findings if f.severity == "info"),
            "by_scanner": {},
        }

        for f in findings:
            summary["by_scanner"].setdefault(f.scanner, 0)
            summary["by_scanner"][f.scanner] += 1

        return summary
