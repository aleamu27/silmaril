import secrets
import dns.resolver
import httpx
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from db.session import AsyncSessionLocal
from db.models import Customer, Domain

router = APIRouter()


# ── Schemas ──────────────────────────────────────────────────────────────────

class RegisterDomainRequest(BaseModel):
    hostname:       str
    customer_email: str


class DomainResponse(BaseModel):
    id:           int
    hostname:     str
    verified:     bool
    verify_token: str
    verified_at:  datetime | None
    last_scan_at: datetime | None

    class Config:
        from_attributes = True


class VerifyResponse(BaseModel):
    verified: bool
    method:   str | None = None
    message:  str


# ── Helpers ───────────────────────────────────────────────────────────────────

async def get_or_create_customer(session, email: str) -> Customer:
    result = await session.scalars(
        select(Customer).where(Customer.email == email)
    )
    customer = result.first()
    if not customer:
        customer = Customer(
            email   = email,
            api_key = secrets.token_hex(32),
        )
        session.add(customer)
        await session.flush()
    return customer


async def verify_dns_txt(hostname: str, token: str) -> bool:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        answers = resolver.resolve(f"_silmaril-verify.{hostname}", "TXT")
        for record in answers:
            if f"silmaril-verify={token}" in record.to_text().strip('"'):
                return True
    except Exception:
        pass
    return False


async def verify_meta_tag(hostname: str, token: str) -> bool:
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            response = await client.get(f"https://{hostname}")
            return f'silmaril-verification" content="{token}' in response.text
    except Exception:
        return False


# ── Routes ────────────────────────────────────────────────────────────────────

@router.post("", response_model=DomainResponse)
async def register_domain(body: RegisterDomainRequest):
    """Register a domain for monitoring. Returns a verification token."""
    hostname = body.hostname.lower().strip().rstrip("/")
    if hostname.startswith(("http://", "https://")):
        hostname = hostname.split("//", 1)[1]

    async with AsyncSessionLocal() as session:
        # Check if domain already exists
        existing = await session.scalars(
            select(Domain).where(Domain.hostname == hostname)
        )
        if existing.first():
            raise HTTPException(status_code=409, detail="Domain already registered")

        customer = await get_or_create_customer(session, body.customer_email)
        token    = secrets.token_urlsafe(32)

        domain = Domain(
            customer_id  = customer.id,
            hostname     = hostname,
            verified     = False,
            verify_token = token,
        )
        session.add(domain)
        await session.commit()
        await session.refresh(domain)

        return domain


@router.post("/{domain_id}/verify", response_model=VerifyResponse)
async def verify_domain(domain_id: int):
    """
    Attempt to verify domain ownership.
    Checks DNS TXT record first, then HTML meta tag.
    """
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")

        if domain.verified:
            return VerifyResponse(verified=True, message="Domain already verified")

        # Try DNS TXT first
        if await verify_dns_txt(domain.hostname, domain.verify_token):
            domain.verified    = True
            domain.verified_at = datetime.now(timezone.utc)
            await session.commit()
            return VerifyResponse(
                verified = True,
                method   = "dns_txt",
                message  = "Domain verified via DNS TXT record",
            )

        # Fall back to meta tag
        if await verify_meta_tag(domain.hostname, domain.verify_token):
            domain.verified    = True
            domain.verified_at = datetime.now(timezone.utc)
            await session.commit()
            return VerifyResponse(
                verified = True,
                method   = "meta_tag",
                message  = "Domain verified via HTML meta tag",
            )

        return VerifyResponse(
            verified = False,
            message  = (
                f"Verification failed. Add one of:\n"
                f"1. DNS TXT record: _silmaril-verify.{domain.hostname} → "
                f"\"silmaril-verify={domain.verify_token}\"\n"
                f"2. HTML meta tag: <meta name=\"silmaril-verification\" "
                f"content=\"{domain.verify_token}\">"
            ),
        )


@router.get("", response_model=list[DomainResponse])
async def list_domains():
    """List all registered domains."""
    async with AsyncSessionLocal() as session:
        result  = await session.scalars(select(Domain))
        domains = result.all()
        return domains


@router.get("/{domain_id}", response_model=DomainResponse)
async def get_domain(domain_id: int):
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")
        return domain
