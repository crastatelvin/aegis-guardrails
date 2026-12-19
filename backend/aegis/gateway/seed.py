"""Bootstrap seeding for tenants, API keys, default policy, and env providers."""

from __future__ import annotations

import logging
import os

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import ApiKey, App, Policy, PolicyVersion, Provider, Tenant, init_db
from ..domain import new_id
from ..policy import DEFAULT_POLICY_YAML, compute_policy_hash, parse_policy, sign_policy
from ..providers import PRESETS
from ..security import encrypt_value, generate_api_key, hash_api_key, mask_secret

logger = logging.getLogger("aegis.seed")

TENANT_ID = "ten_default"
APP_ID = "app_default"


async def seed_defaults(session: AsyncSession) -> None:
    settings = get_settings()
    tenant = await session.get(Tenant, TENANT_ID)
    if tenant is None:
        tenant = Tenant(id=TENANT_ID, name="Default tenant", slug="default", settings={"retention_days": 30})
        session.add(tenant)
        await session.flush()

    app = await session.get(App, APP_ID)
    if app is None:
        app = App(id=APP_ID, tenant_id=TENANT_ID, name="default", env=settings.env)
        session.add(app)
        await session.flush()

    # Bootstrap API key
    existing_keys = (await session.execute(select(ApiKey).where(ApiKey.tenant_id == TENANT_ID))).scalars().all()
    if not existing_keys:
        bootstrap_key = settings.bootstrap_api_key
        if not bootstrap_key:
            if settings.auto_generate_key or settings.is_development:
                bootstrap_key, prefix, key_hash = generate_api_key()
                key_path = settings.ensure_data_dir() / "bootstrap_key.txt"
                key_path.write_text(bootstrap_key)
                logger.warning("Generated bootstrap API key and wrote it to %s", key_path)
            else:
                raise RuntimeError("AEGIS_BOOTSTRAP_API_KEY must be set when auto-generation is disabled")
        else:
            prefix = bootstrap_key.split("_")[1] if bootstrap_key.startswith("aegis_") and "_" in bootstrap_key else "boot"
            key_hash = hash_api_key(bootstrap_key)
        session.add(
            ApiKey(
                id=new_id("key"),
                tenant_id=TENANT_ID,
                app_id=APP_ID,
                name="bootstrap-admin",
                prefix=prefix,
                key_hash=key_hash,
                scopes=["*"],
                env="production",
            )
        )
        await session.flush()

    # Default policy
    policies = (await session.execute(select(Policy).where(Policy.tenant_id == TENANT_ID))).scalars().all()
    if not policies:
        compiled = parse_policy(DEFAULT_POLICY_YAML)
        policy = Policy(
            id=new_id("pol"),
            tenant_id=TENANT_ID,
            app_id=APP_ID,
            name="default",
            description=compiled.description.strip(),
        )
        session.add(policy)
        await session.flush()
        version = PolicyVersion(
            id=new_id("pver"),
            policy_id=policy.id,
            version=1,
            yaml=DEFAULT_POLICY_YAML,
            status="published",
            sha256=compute_policy_hash(DEFAULT_POLICY_YAML),
            signature=sign_policy(DEFAULT_POLICY_YAML, settings.secret_key),
            created_by="system",
        )
        session.add(version)
        await session.flush()
        policy.active_version_id = version.id
        await session.flush()

    # Seed providers from environment variables (configured where a key/base url exists)
    env_providers = [
        ("openai", "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL", "gpt-4o-mini"),
        ("anthropic", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "claude-3-7-sonnet-latest"),
        ("gemini", "GEMINI_API_KEY", "GEMINI_BASE_URL", "GEMINI_MODEL", "gemini-2.5-flash"),
        ("groq", "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL", "llama-3.1-8b-instant"),
        ("deepseek", "DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL", "DEEPSEEK_MODEL", "deepseek-chat"),
        ("mistral", "MISTRAL_API_KEY", "MISTRAL_BASE_URL", "MISTRAL_MODEL", "mistral-small-latest"),
        ("openrouter", "OPENROUTER_API_KEY", "OPENROUTER_BASE_URL", "OPENROUTER_MODEL", "openai/gpt-4o-mini"),
        ("together", "TOGETHER_API_KEY", "TOGETHER_BASE_URL", "TOGETHER_MODEL", None),
        ("xai", "XAI_API_KEY", "XAI_BASE_URL", "XAI_MODEL", "grok-2-latest"),
        ("fireworks", "FIREWORKS_API_KEY", "FIREWORKS_BASE_URL", "FIREWORKS_MODEL", "accounts/fireworks/models/llama-v3p1-8b-instruct"),
        ("perplexity", "PERPLEXITY_API_KEY", "PERPLEXITY_BASE_URL", "PERPLEXITY_MODEL", "sonar"),
    ]
    existing_providers = (await session.execute(select(Provider).where(Provider.tenant_id == TENANT_ID))).scalars().all()
    existing_names = {p.name for p in existing_providers}
    for preset_id, key_env, base_env, model_env, default_model in env_providers:
        api_key = os.getenv(key_env)
        if not api_key or preset_id in existing_names:
            continue
        preset = PRESETS[preset_id]
        session.add(
            Provider(
                id=new_id("prov"),
                tenant_id=TENANT_ID,
                name=preset_id,
                kind=preset["kind"],
                base_url=os.getenv(base_env) or preset["base_url"],
                api_key_encrypted=encrypt_value(api_key, purpose="provider", tenant_id=TENANT_ID),
                api_key_hint=mask_secret(api_key),
                default_model=os.getenv(model_env) or default_model,
                models=list(preset.get("models", [])),
                priority=10 + len(existing_providers),
                enabled=True,
                config={},
            )
        )
        logger.info("Seeded provider '%s' from environment", preset_id)

    # Local Ollama provider if OLLAMA_BASE_URL is set (never requires a key)
    ollama_url = os.getenv("OLLAMA_BASE_URL")
    if ollama_url and "ollama" not in existing_names:
        session.add(
            Provider(
                id=new_id("prov"),
                tenant_id=TENANT_ID,
                name="ollama",
                kind="ollama",
                base_url=ollama_url,
                api_key_encrypted=None,
                api_key_hint=None,
                default_model=os.getenv("OLLAMA_MODEL", "llama3.2"),
                models=[],
                priority=1,
                enabled=True,
                config={},
            )
        )
        logger.info("Seeded local Ollama provider at %s", ollama_url)

    await session.commit()


async def init_app_data() -> None:
    await init_db()
    from ..db import get_session_factory

    factory = get_session_factory()
    async with factory() as session:
        await seed_defaults(session)
