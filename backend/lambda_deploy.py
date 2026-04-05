"""
Auto-deploy the OSINT Pipeline Lambda function.

Flow:
  1. Check if the Lambda function exists (get_function)
  2. If not: create ECR repo → build+push image → create Lambda
  3. Cache the "deployed" state so we don't re-check every invocation
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import time
from typing import Any, Optional

import settings_cache

logger = logging.getLogger("lambda_deploy")

# In-memory cache: None = unknown, True = deployed, False = deploy failed
_deploy_state: Optional[bool] = None
_deploy_lock = asyncio.Lock()

LAMBDA_TIMEOUT   = 600   # seconds (10 min max for active recon tools)
LAMBDA_MEMORY    = 1024  # MB
LAMBDA_ROLE_ARN  = ""    # Set via settings AWS_LAMBDA_ROLE_ARN or auto-created


async def ensure_deployed() -> tuple[bool, str]:
    """
    Ensure the Lambda function is deployed.
    Returns (ok: bool, message: str).
    """
    global _deploy_state

    if _deploy_state is True:
        return True, "Lambda already deployed"

    async with _deploy_lock:
        if _deploy_state is True:
            return True, "Lambda already deployed"

        ok, msg = await _check_or_deploy()
        _deploy_state = ok
        return ok, msg


def invalidate_cache() -> None:
    global _deploy_state
    _deploy_state = None


async def _check_or_deploy() -> tuple[bool, str]:
    access_key  = await settings_cache.get("AWS_ACCESS_KEY_ID")
    secret_key  = await settings_cache.get("AWS_SECRET_ACCESS_KEY")
    region      = await settings_cache.get("AWS_REGION", "eu-west-1")
    func_name   = await settings_cache.get("AWS_LAMBDA_FUNCTION_NAME", "osint-pipeline-runner")
    role_arn    = await settings_cache.get("AWS_LAMBDA_ROLE_ARN", "")

    if not access_key or not secret_key:
        return False, "AWS credentials not configured"

    try:
        import boto3
    except ImportError:
        return False, "boto3 not installed"

    session = boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
    )

    lambda_client = session.client("lambda")
    ecr_client    = session.client("ecr")
    iam_client    = session.client("iam")
    sts_client    = session.client("sts")

    loop = asyncio.get_running_loop()

    # ── Step 1: check if Lambda exists ──────────────────────────────────────
    def _check_lambda() -> Optional[dict]:
        try:
            return lambda_client.get_function(FunctionName=func_name)
        except lambda_client.exceptions.ResourceNotFoundException:
            return None

    logger.info("[lambda_deploy] Checking if %s exists…", func_name)
    existing = await loop.run_in_executor(None, _check_lambda)

    if existing:
        state = existing.get("Configuration", {}).get("State", "")
        logger.info("[lambda_deploy] Function exists, state=%s", state)
        # Check if image is up to date (compare ECR image digest)
        # For now, trust the state — re-deploy manually via invalidate_cache() + redeploy endpoint
        return True, f"Lambda '{func_name}' already deployed (state={state})"

    # ── Step 2: get AWS account ID ───────────────────────────────────────────
    logger.info("[lambda_deploy] Function not found, deploying…")
    account_id = await loop.run_in_executor(None, lambda: sts_client.get_caller_identity()["Account"])

    # ── Step 3: create ECR repo (idempotent) ─────────────────────────────────
    ecr_repo   = func_name
    ecr_uri    = f"{account_id}.dkr.ecr.{region}.amazonaws.com/{ecr_repo}"
    image_uri  = f"{ecr_uri}:latest"

    def _ensure_ecr_repo() -> str:
        try:
            resp = ecr_client.create_repository(repositoryName=ecr_repo)
            return resp["repository"]["repositoryUri"]
        except ecr_client.exceptions.RepositoryAlreadyExistsException:
            resp = ecr_client.describe_repositories(repositoryNames=[ecr_repo])
            return resp["repositories"][0]["repositoryUri"]

    logger.info("[lambda_deploy] Ensuring ECR repo %s…", ecr_repo)
    await loop.run_in_executor(None, _ensure_ecr_repo)

    # ── Step 4: build & push Docker image ────────────────────────────────────
    logger.info("[lambda_deploy] Building and pushing Docker image to %s…", image_uri)
    ok, msg = await _build_and_push(ecr_uri, image_uri, region, access_key, secret_key)
    if not ok:
        return False, f"Docker build/push failed: {msg}"

    # ── Step 5: create IAM execution role if not provided ────────────────────
    if not role_arn:
        logger.info("[lambda_deploy] No role ARN provided, creating one…")
        role_arn = await loop.run_in_executor(None, lambda: _ensure_lambda_role(iam_client, func_name))

    # ── Step 6: create Lambda function ───────────────────────────────────────
    logger.info("[lambda_deploy] Creating Lambda function %s…", func_name)

    def _create_lambda() -> None:
        import platform as _platform
        _larch = "arm64" if _platform.machine().lower() in ("aarch64", "arm64") else "x86_64"
        lambda_client.create_function(
            FunctionName=func_name,
            PackageType="Image",
            Code={"ImageUri": image_uri},
            Role=role_arn,
            Timeout=LAMBDA_TIMEOUT,
            MemorySize=LAMBDA_MEMORY,
            Architectures=[_larch],
            Description="OSINT Pipeline tool executor",
        )
        # Wait until active
        for _ in range(30):
            resp = lambda_client.get_function(FunctionName=func_name)
            state = resp["Configuration"].get("State", "")
            if state == "Active":
                break
            time.sleep(5)

    await loop.run_in_executor(None, _create_lambda)
    return True, f"Lambda '{func_name}' deployed successfully"


async def _build_and_push(ecr_uri: str, image_uri: str, region: str, access_key: str, secret_key: str) -> tuple[bool, str]:
    """Build the Docker image and push to ECR."""
    # Project root: mounted at /app/project, or fall back to parent of backend/
    project_root = "/app/project" if os.path.exists("/app/project/Dockerfile") else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    env = {**os.environ, "AWS_ACCESS_KEY_ID": access_key, "AWS_SECRET_ACCESS_KEY": secret_key}

    async def run(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            **kwargs,
        )
        stdout, stderr = await proc.communicate()
        return proc.returncode or 0, stdout.decode(), stderr.decode()

    # ECR login
    code, out, err = await run([
        "sh", "-c",
        f"aws ecr get-login-password --region {region} | "
        f"docker login --username AWS --password-stdin {ecr_uri}",
    ])
    if code != 0:
        return False, f"ECR login failed: {err}"

    # Detect host arch → pick matching Lambda arch (no cross-compilation needed)
    import platform as _platform
    host_machine = _platform.machine().lower()
    if host_machine in ("aarch64", "arm64"):
        lambda_arch = "arm64"
        docker_platform = "linux/arm64"
    else:
        lambda_arch = "x86_64"
        docker_platform = "linux/amd64"
    logger.info("[lambda_deploy] host=%s → Lambda arch=%s platform=%s", host_machine, lambda_arch, docker_platform)

    # Docker build — use Dockerfile.lambda if it exists, buildx for BuildKit
    lambda_dockerfile = os.path.join(project_root, "Dockerfile.lambda")
    dockerfile_flag = ["-f", lambda_dockerfile] if os.path.exists(lambda_dockerfile) else []
    # --provenance=false --sbom=false → force Docker manifest v2 (Lambda rejects OCI index)
    # --progress=plain → ensures stdout/stderr are flushed and closed after build
    build_cmd = (
        ["docker", "buildx", "build",
         "--platform", docker_platform,
         "--build-arg", f"LAMBDA_ARCH={lambda_arch}",
         "--provenance=false", "--sbom=false",
         "--progress=plain",
         "--load"]
        + dockerfile_flag + ["-t", image_uri, project_root]
    )
    try:
        code, out, err = await asyncio.wait_for(run(build_cmd, cwd=project_root), timeout=1200)
    except asyncio.TimeoutError:
        return False, "Docker build timed out after 20 minutes"
    if code != 0:
        return False, f"Docker build failed: {err[-500:]}"

    # Docker push (with timeout)
    try:
        code, out, err = await asyncio.wait_for(run(["docker", "push", image_uri]), timeout=600)
    except asyncio.TimeoutError:
        return False, "Docker push timed out after 10 minutes"
    if code != 0:
        return False, f"Docker push failed: {err[-500:]}"

    return True, "OK"


def _ensure_lambda_role(iam_client: Any, func_name: str) -> str:
    """Create a basic Lambda execution role and return its ARN."""
    role_name = f"{func_name}-exec-role"
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    try:
        resp = iam_client.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=trust,
            Description="Auto-created by OSINT Pipeline",
        )
        arn = resp["Role"]["Arn"]
        # Attach basic execution policy
        iam_client.attach_role_policy(
            RoleName=role_name,
            PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        )
        # Wait for role propagation
        time.sleep(10)
        return arn
    except iam_client.exceptions.EntityAlreadyExistsException:
        resp = iam_client.get_role(RoleName=role_name)
        return resp["Role"]["Arn"]


async def _force_update() -> tuple[bool, str]:
    """Force rebuild+push image and update Lambda code."""
    access_key  = await settings_cache.get("AWS_ACCESS_KEY_ID")
    secret_key  = await settings_cache.get("AWS_SECRET_ACCESS_KEY")
    region      = await settings_cache.get("AWS_REGION", "eu-west-1")
    func_name   = await settings_cache.get("AWS_LAMBDA_FUNCTION_NAME", "osint-pipeline-runner")

    try:
        import boto3
    except ImportError:
        return False, "boto3 not installed"

    session = boto3.Session(aws_access_key_id=access_key, aws_secret_access_key=secret_key, region_name=region)
    sts_client    = session.client("sts")
    lambda_client = session.client("lambda")
    ecr_client    = session.client("ecr")
    iam_client    = session.client("iam")
    loop = asyncio.get_running_loop()

    account_id = await loop.run_in_executor(None, lambda: sts_client.get_caller_identity()["Account"])
    ecr_uri   = f"{account_id}.dkr.ecr.{region}.amazonaws.com/{func_name}"
    image_uri = f"{ecr_uri}:latest"
    role_arn  = await settings_cache.get("AWS_LAMBDA_ROLE_ARN", "")

    import platform as _platform
    target_arch = "arm64" if _platform.machine().lower() in ("aarch64", "arm64") else "x86_64"

    # Ensure ECR repo exists
    def _ensure_ecr():
        try:
            ecr_client.create_repository(repositoryName=func_name)
        except ecr_client.exceptions.RepositoryAlreadyExistsException:
            pass
    await loop.run_in_executor(None, _ensure_ecr)

    # Rebuild and push
    logger.info("[lambda_deploy] Force update: building %s…", image_uri)
    ok, msg = await _build_and_push(ecr_uri, image_uri, region, access_key, secret_key)
    if not ok:
        return False, f"Build/push failed: {msg}"

    # Delete and recreate Lambda if architecture changed (amd64→arm64)
    def _recreate():
        try:
            existing = lambda_client.get_function(FunctionName=func_name)
            current_arch = existing["Configuration"].get("Architectures", ["x86_64"])[0]
            if current_arch != target_arch:
                logger.info("[lambda_deploy] Deleting old %s Lambda (arch=%s) to recreate as arm64…", func_name, current_arch)
                lambda_client.delete_function(FunctionName=func_name)
                time.sleep(3)
                raise Exception("deleted")  # fall through to create
            # Same arch — just update code
            lambda_client.update_function_code(FunctionName=func_name, ImageUri=image_uri)
            for _ in range(30):
                resp = lambda_client.get_function(FunctionName=func_name)
                if resp["Configuration"].get("LastUpdateStatus") == "Successful":
                    return
                time.sleep(5)
        except lambda_client.exceptions.ResourceNotFoundException:
            pass
        except Exception as e:
            if "deleted" not in str(e):
                raise
        # Create fresh
        role = role_arn or _ensure_lambda_role(iam_client, func_name)
        lambda_client.create_function(
            FunctionName=func_name,
            PackageType="Image",
            Code={"ImageUri": image_uri},
            Role=role,
            Timeout=LAMBDA_TIMEOUT,
            MemorySize=LAMBDA_MEMORY,
            Architectures=[target_arch],
            Description="OSINT Pipeline tool executor",
        )
        for _ in range(30):
            resp = lambda_client.get_function(FunctionName=func_name)
            if resp["Configuration"].get("State") == "Active":
                return
            time.sleep(5)

    await loop.run_in_executor(None, _recreate)
    return True, f"Lambda '{func_name}' updated ({target_arch})"
