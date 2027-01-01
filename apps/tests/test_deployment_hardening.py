import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from unittest import TestCase


ROOT = Path(__file__).resolve().parents[2]

LOG_ARCHIVE_CREDENTIALS = (
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "S3_STORAGE_BUCKET_NAME",
    "S3_ENDPOINT_URL",
    "S3_SIGNATURE_VERSION",
    "AWS_S3_ACCESS_KEY",
    "AWS_S3_SECRET_ACCESS_KEY",
    "AWS_S3_LOGS_BUCKET",
    "AWS_S3_LOGS_ENDPOINT",
    "AWS_S3_LOGS_REGION",
    "LOGS_S3_ACCESS_KEY_ID",
    "LOGS_S3_SECRET_ACCESS_KEY",
    "LOGS_S3_BUCKET",
    "LOGS_S3_ENDPOINT",
)
NOTIFICATION_CREDENTIALS = (
    "POSTMARK_API_KEY",
    "POSTMARK_DOMAIN",
    "POSTMARK_EMAIL",
    "POSTMARK_API_URL",
    "SES_REGION_NAME",
    "SES_REGION_ENDPOINT",
    "SES_ACCESS_KEY_ID",
    "SES_SECRET_ACCESS_KEY",
    "AWS_SES_REGION_NAME",
    "AWS_SES_REGION_ENDPOINT",
    "AWS_SES_ACCESS_KEY_ID",
    "AWS_SES_SECRET_ACCESS_KEY",
    "MAILGUN_DOMAIN",
    "MAILGUN_EMAIL",
    "MAILGUN_API_KEY",
    "MAILGUN_API_URL",
    "EMAIL_PROVIDER",
    "SLACK_TOKEN_URL",
    "SLACK_CLIENT_ID",
    "SLACK_CLIENT_SECRET",
    "TELEGRAM_BOT_KEY",
)
CLOUD_PROVIDER_CREDENTIALS = (
    "DIGITALOCEAN_APP_CLIENT_ID",
    "DIGITALOCEAN_APP_CLIENT_SECRET",
    "OVH_CA_APP_KEY",
    "OVH_CA_APP_SECRET",
    "OVH_EU_APP_KEY",
    "OVH_EU_APP_SECRET",
    "OVH_US_APP_KEY",
    "OVH_US_APP_SECRET",
)
BASECAMP_CREDENTIALS = (
    "BASECAMP_CLIENT_ID",
    "BASECAMP_CLIENT_SECRET",
)
STORAGE_PROVIDER_CREDENTIALS = (
    "DROPBOX_APP_KEY",
    "DROPBOX_APP_SECRET",
    "PCLOUD_CLIENT_ID",
    "PCLOUD_CLIENT_SECRET",
    "MS_CLIENT_ID",
    "MS_OBJECT_ID",
    "MS_TENANT_ID",
    "MS_APPLICATION_ID",
    "MS_CLIENT_SECRET_VALUE",
    "MS_CLIENT_SECRET_ID",
    "GOOGLE_CLIENT_ID",
    "GOOGLE_CLIENT_SECRET",
)
OPTIONAL_INTEGRATION_CREDENTIALS = (
    LOG_ARCHIVE_CREDENTIALS
    + NOTIFICATION_CREDENTIALS
    + CLOUD_PROVIDER_CREDENTIALS
    + BASECAMP_CREDENTIALS
    + STORAGE_PROVIDER_CREDENTIALS
)
INTEGRATION_CREDENTIAL_ALLOWLIST = {
    "db-provision": frozenset(),
    "migrate": frozenset(),
    "db-seal": frozenset(),
    "preflight": frozenset(),
    "app": frozenset(OPTIONAL_INTEGRATION_CREDENTIALS),
    "worker-cloud": frozenset(CLOUD_PROVIDER_CREDENTIALS),
    "worker-database": frozenset(),
    "worker-files": frozenset(BASECAMP_CREDENTIALS),
    "worker-storage": frozenset(STORAGE_PROVIDER_CREDENTIALS),
    "worker-logs": frozenset(NOTIFICATION_CREDENTIALS),
    "beat": frozenset(),
}


class DeploymentHardeningContractTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        manifest = ast.parse(
            (ROOT / "backupsheep" / "celery_task_manifest.py").read_text(
                encoding="utf-8"
            )
        )
        policies = next(
            node.value
            for node in manifest.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "TASK_POLICIES"
        )
        cls.task_queues = {
            key.value: value.args[0].value
            for key, value in zip(policies.keys, policies.values, strict=True)
        }

    def service_block(self, name):
        match = re.search(
            rf"^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z][a-z0-9-]*:\n|^networks:\n)",
            self.compose,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, f"missing Compose service {name}")
        return match.group("body")

    def test_compose_binds_web_to_loopback_by_default(self):
        self.assertIn(
            "${BACKUPSHEEP_BIND_ADDRESS:-127.0.0.1}:"
            "${BACKUPSHEEP_BIND_PORT:-8000}:8000",
            self.compose,
        )
        self.assertNotIn('- "8000:8000"', self.compose)

    def test_bundled_postgres_uses_the_new_digest_pinned_alpine_icu_runtime(self):
        postgres_dockerfile = (ROOT / "Dockerfile.postgres").read_text(encoding="utf-8")
        self.assertIn(
            "postgres:18.6-alpine3.24@sha256:"
            "d3e1620b530c944afa6e887d22eb899824da68e19c52024bf98f5220c88a65b2",
            postgres_dockerfile,
        )
        self.assertIn("apk add --no-cache \\", postgres_dockerfile)
        self.assertIn("'su-exec=0.3-r0'", postgres_dockerfile)
        self.assertNotIn("apk upgrade", postgres_dockerfile)
        self.assertIn("USER 70:70", postgres_dockerfile)
        database = self.service_block("db")
        self.assertIn("--locale-provider=icu --icu-locale=und", database)
        self.assertIn("source: postgres_data_v1", database)
        self.assertIn("target: /var/lib/postgresql", database)
        self.assertIn("nocopy: false", database)
        self.assertNotIn("pgdata:/var/lib/postgresql", database)

    def test_bundled_rabbitmq_derivatives_patch_exact_upstream_runtimes(self):
        expected = {
            "Dockerfile.rabbitmq": (
                "rabbitmq:4.3.6-alpine@sha256:"
                "2531fe16e1cb4ec4086d3eaa63118c8f074dd98620d55f022f453a397b18f037",
                'runtime-generation="4.3.6-alpine3.23-openssl3.5.8-v2"',
            ),
            "Dockerfile.rabbitmq-upgrade": (
                "rabbitmq:4.2.9-alpine@sha256:"
                "b5c3420a9bf1066be2a01edf5bafbe846fc7a23e9f7cc5b36c04421d1eeb5af0",
                'runtime-generation="4.2.9-alpine3.23-openssl3.5.8-v2"',
            ),
        }
        for path, (base, generation) in expected.items():
            with self.subTest(path=path):
                dockerfile = (ROOT / path).read_text(encoding="utf-8")
                self.assertIn(f"FROM {base}", dockerfile)
                self.assertIn(generation, dockerfile)
                self.assertIn("'libcrypto3=3.5.8-r0'", dockerfile)
                self.assertIn("'libssl3=3.5.8-r0'", dockerfile)
                self.assertIn('openssl-runtime-version="3.5.8"', dockerfile)
                self.assertIn("crypto:info_lib()", dockerfile)
                self.assertIn("/proc/self/maps", dockerfile)
                self.assertIn('enabled-plugins="none"', dockerfile)
                self.assertIn(
                    "rabbitmq-plugins disable --offline rabbitmq_prometheus",
                    dockerfile,
                )
                self.assertIn("USER 100:101", dockerfile)
                self.assertNotIn("apk upgrade", dockerfile)

        legacy = (ROOT / "Dockerfile.rabbitmq-legacy-source").read_text(
            encoding="utf-8"
        )
        for expected in (
            "FROM rabbitmq:3.13.7@sha256:"
            "87178a0ee3e2f52980ba356d38646ed1056705ff2d5ff281f8965456eaa0c1e3",
            "FROM rabbitmq:4.3.5@sha256:"
            "f3aa266b9f3ee3d06c6658804aa3b8e4474bfc18880dcc20f469995a728c298b AS openssl-runtime",
            "FROM erlang:26.2.5.21@sha256:"
            "f9007e3e435761bd7f88aafa4bfab20fd4107baa88e3ff45e935ef2aa3e892d5 AS erlang-runtime",
            'runtime-generation="3.13.7-otp26.2.5.21-openssl3.5.8-v3"',
            'erlang-runtime-version="26.2.5.21"',
            'openssl-runtime-version="3.5.8"',
            "COPY --from=openssl-runtime /opt/openssl/ /opt/openssl-3.5.8/",
            "COPY --from=erlang-runtime /usr/local/lib/erlang/ /opt/erlang-26.2.5.21/",
            "RUN --mount=from=openssl-runtime,source=/etc/ssl/certs/ca-certificates.crt",
            "snapshot_id='20260831T131500Z'",
            "https://snapshot.ubuntu.com/ubuntu/${snapshot_id}/",
            "Suites: noble noble-updates noble-security",
            "Components: main",
            "Architectures: amd64",
            "APT::Update::Error-Mode=any",
            "snapshot_apt_retry()",
            'while [ "$snapshot_attempt" -le 4 ]; do',
            '1) sleep 15',
            '2) sleep 30',
            '3) sleep 60',
            '4) return "$snapshot_status"',
            'if [ "$snapshot_status" -ge 126 ]; then',
            "snapshot_apt_retry apt-get -o APT::Update::Error-Mode=any update",
            "snapshot_apt_retry apt-get install --yes --no-install-recommends --only-upgrade",
            'Acquire::Retries "3"',
            'Acquire::https::Timeout "30"',
            "apt-get indextargets --format '$(URI)'",
            "Ubuntu metadata escaped the reviewed snapshot:",
            "9481fcd95f41b221f02f14d896535fe500bec539bc563c4cdca1acee483a8bdd",
            'com.backupsheep.ubuntu.snapshot="20260831T131500Z"',
            'test "$(dpkg --print-architecture)" = amd64',
            "test ! -e /etc/apt/sources.list",
            "find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1",
            "ENV LD_LIBRARY_PATH=/opt/openssl/lib",
            "/opt/erlang/releases/26/OTP_VERSION",
            "crypto:info_lib()",
            "/proc/self/maps",
            "rm -f /usr/sbin/gosu",
            "! command -v gosu",
            "'gpgv=2.4.4-2ubuntu17.4'",
            "'libssl3t64=3.0.13-0ubuntu3.15'",
            "'openssl=3.0.13-0ubuntu3.15'",
            "--only-upgrade",
            'enabled-plugins="none"',
            "rabbitmq-plugins disable --offline rabbitmq_prometheus",
            "USER 999:999",
        ):
            self.assertIn(expected, legacy)
        self.assertEqual(legacy.count("snapshot_apt_retry "), 2)
        self.assertIn("else \\\n                snapshot_status=$?;", legacy)
        self.assertNotIn("|| true", legacy)
        self.assertIn(
            "rm -f \\\n        /etc/apt/apt.conf.d/98backupsheep-snapshot-retries",
            legacy,
        )
        self.assertNotIn("apt-get upgrade", legacy)
        self.assertNotIn("dist-upgrade", legacy)
        self.assertNotIn("archive.ubuntu.com", legacy)
        self.assertNotIn("security.ubuntu.com", legacy)
        for forbidden in (
            "trusted=yes",
            "AllowUnauthenticated",
            "Check-Valid-Until",
            "Verify-Peer",
            "Verify-Host",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, legacy)

    def test_release_verifier_rebuilds_exact_cosign_source_with_fixed_graph(self):
        dockerfile = (ROOT / "Dockerfile.release-verifier").read_text(
            encoding="utf-8"
        )
        for expected in (
            "golang:1.26.6-alpine3.23@sha256:"
            "e57c41c1d5864341031181b0db34b9a537bb5773eb6428e4e5bdaea0f9135406",
            "11926fa5bbbbde47e88fc006b625a17769b743b2",
            "3a718446bac51466efff6853639e1ca108b456ecbf07cd92938f548715d22d6b",
            "golang.org/x/mod@v0.40.0",
            "golang.org/x/text@v0.40.0",
            "google.golang.org/grpc@v1.83.1",
            "10021c26ab98a414a32d052df89953d9f423e86f67051eba5b57a5876fd2c78a",
            "58f6f6b2fedc61ff24ff6be9286e41aea84d12e5bf5dec42f6ad07b25e42d56f",
            "b913f70c7e494d63e88eef7da2b937d463085d120aac35a6bea66f5676cb920a",
            "v3.1.3-backupsheep.2",
            "2026-09-04T00:00:00Z",
            "FROM scratch",
            "USER 65532:65532",
            'ENTRYPOINT ["/ko-app/cosign"]',
            "--chmod=a=r",
            "--chmod=a=rx",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, dockerfile)
        self.assertIn("GOTOOLCHAIN=local", dockerfile)
        self.assertNotIn("--chmod=0444", dockerfile)
        self.assertNotIn("--chmod=0555", dockerfile)
        self.assertNotIn("apk upgrade", dockerfile)

    def test_postgres_logical_runtime_migration_is_deterministic_and_fail_closed(self):
        migration = (
            ROOT / "deploy" / "postgres" / "migrate-runtime.sh"
        ).read_text(encoding="utf-8")
        witness = (
            ROOT / "deploy" / "postgres" / "storage-witness.sh"
        ).read_text(encoding="utf-8")
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")

        self.assertIn("SHOW server_version_num", migration)
        self.assertIn('[[ "$source_version_num" == 180006 ]]', migration)
        self.assertNotIn("source_version=\"$(psql_source 'SHOW server_version')\"", migration)
        self.assertIn('grep -Eq "(GLIBC|GNU libc)"', migration)
        self.assertIn("SHOW server_version_num", witness)

        self.assertIn("BackupSheep/postgres-dump-restrict/v1", migration)
        self.assertIn("openssl dgst -sha256", migration)
        self.assertEqual(migration.count('--restrict-key="$6"'), 1)
        for exact_header in (
            "^-- Dumped from database version .*",
            "^-- Dumped by pg_dump version .*",
        ):
            self.assertIn(exact_header, migration)
        self.assertNotIn("pg_dumpall", migration)

        evidence_classification = migration.index(
            'classified_evidence="$(classify_existing_target_evidence'
        )
        state_read = migration.index(
            'evidence_state="$(sed -n \'1p\' <<< "$classified_evidence")"'
        )
        complete_branch = migration.index(
            'if [[ "$evidence_state" == complete ]]'
        )
        pending_reset = migration.index(
            '"$docker_bin" volume rm "$target_volume"'
        )
        self.assertLess(evidence_classification, state_read)
        self.assertLess(state_read, complete_branch)
        self.assertLess(complete_branch, pending_reset)
        self.assertIn(
            '[[ "$evidence_state" == absent || "$evidence_state" == pending-empty ]]',
            migration,
        )
        self.assertIn('if [[ "$evidence_state" == pending-receipt ]]', migration)
        self.assertNotIn('marker_status="', migration)

        self.assertIn("migration-bootstrap.XXXXXXXX", migration)
        self.assertIn("migration-restore.XXXXXXXX", migration)
        self.assertIn("/run/secrets/source_password:ro", migration)
        self.assertIn("/run/secrets/restore_password:ro", migration)
        self.assertIn("legacy source server must not mount a plaintext credential", migration)
        self.assertIn("ephemeral restore credential remains after migration", migration)
        self.assertIn("bootstrap role is not first in the ordered stock inventory", migration)
        self.assertIn('grep -Fxq -- "$database_owner"', migration)
        self.assertIn('grep -Fxq -- "${data_volume}|${data_target}"', migration)
        self.assertIn("__BACKUPSHEEP_DOCKER_LABEL_FRAME_V1__", migration)
        self.assertIn("{{len .}}:{{.}}", migration)
        self.assertIn('[[ "$label_value" != *[[:cntrl:]]* ]]', migration)
        self.assertNotIn("{{index .Config.Labels", migration)
        self.assertNotIn("{{index .Labels", migration)
        for catalog in (
            "pg_tablespace",
            "pg_event_trigger",
            "pg_foreign_data_wrapper",
            "pg_foreign_server",
            "pg_foreign_table",
            "pg_user_mapping",
            "pg_publication",
            "pg_subscription",
        ):
            self.assertIn(catalog, migration)

        configure = installer.split(
            "configure_postgres_storage_generation() {", 1
        )[1].split("\n}\n", 1)[0]
        self.assertNotIn("legacy PostgreSQL volume must be detached", configure)
        ownership = installer.split("validate_compose_project_ownership() {", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("exact retained UID/GID-999 database container", ownership)
        start_core = installer.split("start_core() {", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(
            start_core.index("stop_operations"),
            start_core.index("run_postgres_runtime_migration"),
        )
        migrate_runner = installer.split(
            "run_postgres_runtime_migration() {", 1
        )[1].split("\n}\n", 1)[0]
        self.assertNotIn("prove legacy PostgreSQL detachment", migrate_runner)
        self.assertIn("is_exact_interrupted_postgres_source", ownership)
        self.assertIn("pg_catalog.pg_attribute", migration)
        self.assertNotIn("REVOKE ALL ON ALL TYPES", migration)
        self.assertIn("REVOKE USAGE ON TYPE %I.%I FROM PUBLIC", migration)
        self.assertEqual(migration.count("pg_catalog.array_subscript_handler"), 2)

    def test_postgres_migration_hostile_label_bytes_never_reach_deletion(self):
        migration = ROOT / "deploy" / "postgres" / "migrate-runtime.sh"
        project = "backupsheep"
        installation_id = "a" * 64
        source_image_id = "sha256:" + "b" * 64
        storage_witness = "c" * 64
        roles = ",".join(
            f"backupsheep_{role}"
            for role in (
                "bootstrap",
                "migrator",
                "app",
                "preflight",
                "beat",
                "cloud",
                "database",
                "files",
                "storage",
                "logs",
            )
        )
        hostile_labels = {
            "line-feed": b"backupsheep\n",
            "nul": b"backupsheep\x00",
            "frame-marker": (
                b"backupsheep__BACKUPSHEEP_DOCKER_LABEL_FRAME_V1__"
            ),
            "utf8": "backupshéep".encode(),
        }
        mock_source = r'''#!/usr/bin/env python3
import os
from pathlib import Path
import sys

arguments = sys.argv[1:]
source_volume = os.environ["MOCK_SOURCE_VOLUME"]
mutation_log = Path(os.environ["MOCK_MUTATION_LOG"])

if arguments and (
    arguments[0] in {"rm", "run", "stop"}
    or arguments[:2] in (["volume", "create"], ["volume", "rm"])
):
    with mutation_log.open("ab") as handle:
        handle.write((" ".join(arguments) + "\n").encode())
    raise SystemExit(97)

if arguments and arguments[0] == "ps":
    raise SystemExit(0)

if arguments[:2] == ["info", "--format"]:
    print("Docker Desktop|linux")
    raise SystemExit(0)

if arguments[:2] == ["volume", "inspect"]:
    resource = arguments[-1]
    if resource != source_volume:
        raise SystemExit(1)
    if "--format" not in arguments:
        raise SystemExit(0)
    template = arguments[arguments.index("--format") + 1]
    if template == "{{.Name}}":
        print(source_volume)
        raise SystemExit(0)
    if "com.docker.compose.project" in template:
        payload = bytes.fromhex(os.environ["MOCK_LABEL_HEX"])
        marker = b"__BACKUPSHEEP_DOCKER_LABEL_FRAME_V1__"
        sys.stdout.buffer.write(str(len(payload)).encode() + b":" + payload + marker + b"\n")
        raise SystemExit(0)
    raise SystemExit(98)

raise SystemExit(99)
'''

        for scenario, hostile_label in hostile_labels.items():
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                temporary_path = Path(temporary)
                mock_docker = temporary_path / "docker"
                mock_docker.write_text(mock_source, encoding="utf-8")
                mock_docker.chmod(0o700)
                secret_file = temporary_path / "db_bootstrap_password"
                secret_file.write_text("test-only-source-password\n", encoding="ascii")
                secret_file.chmod(0o600)
                mutation_log = temporary_path / "mutations.log"
                source_volume = f"{project}_pgdata"
                environment = os.environ.copy()
                environment.update(
                    LC_ALL="tr_TR.UTF-8",
                    MOCK_SOURCE_VOLUME=source_volume,
                    MOCK_MUTATION_LOG=str(mutation_log),
                    MOCK_LABEL_HEX=hostile_label.hex(),
                )
                result = subprocess.run(
                    [
                        "bash",
                        str(migration),
                        str(mock_docker),
                        project,
                        installation_id,
                        source_image_id,
                        "target-image:test",
                        source_volume,
                        f"{project}_postgres_data_v1",
                        str(secret_file),
                        "backupsheep",
                        "backupsheep_bootstrap",
                        roles,
                        storage_witness,
                        "migrated-debian-v1",
                        "3",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=environment,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("legacy source volume ownership is invalid", result.stderr)
                self.assertFalse(
                    mutation_log.exists(),
                    f"hostile {scenario} label reached mutation: "
                    + (mutation_log.read_text() if mutation_log.exists() else ""),
                )

    def test_compose_project_identity_is_required_by_the_model(self):
        self.assertIn(
            'name: "${BACKUPSHEEP_COMPOSE_PROJECT_NAME:', self.compose
        )

    def test_supply_chain_ci_supplies_compose_ownership_witnesses(self):
        workflow = (
            ROOT / ".github" / "workflows" / "supply-chain-security.yml"
        ).read_text(encoding="utf-8")

        self.assertRegex(
            workflow,
            r'BACKUPSHEEP_COMPOSE_PROJECT_NAME:\s+["\']backupsheep-ci["\']',
        )
        self.assertRegex(
            workflow,
            r'BACKUPSHEEP_INSTALLATION_ID:\s+["\'][0-9a-f]{64}["\']',
        )
        self.assertRegex(
            workflow,
            r'BACKUPSHEEP_DATABASE_IDENTITY_GENERATION:\s+["\']3["\']',
        )
        self.assertRegex(
            workflow,
            r'BACKUPSHEEP_CELERY_SECURITY_GENERATION:\s+["\']3["\']',
        )

    def test_supply_chain_ci_validates_enterprise_javascript_at_build_time(self):
        workflow = (
            ROOT / ".github" / "workflows" / "supply-chain-security.yml"
        ).read_text(encoding="utf-8")
        dependency_job = workflow.split(
            "  dependency-and-deployment-checks:\n", 1
        )[1].split("\n  application-security-regression:\n", 1)[0]

        self.assertIn(
            "name: Validate enterprise integration controller JavaScript",
            dependency_job,
        )
        self.assertIn("python - <<'PY' | node --check", dependency_job)

    def test_supply_chain_ci_blocks_on_the_full_offline_application_suite(self):
        workflow = (
            ROOT / ".github" / "workflows" / "supply-chain-security.yml"
        ).read_text(encoding="utf-8")
        gate = workflow.split("  application-security-regression:\n", 1)[1]

        for required in (
            "name: Full application/security regression gate",
            "runs-on: ubuntu-24.04",
            "Refusing to load a checkout .env in the regression gate",
            "Refusing a pre-existing checkout _storage path",
            "Refusing a pre-existing CI image-tag collision",
            'com.backupsheep.ci-run=$TEST_OWNERSHIP_VALUE',
            ".backupsheep-ci-owner",
            "--network-alias db",
            "--env DB_HOST=db",
            '--file Dockerfile --tag "$TEST_APP_IMAGE"',
            '--file Dockerfile.postgres --tag "$TEST_POSTGRES_IMAGE"',
            '--file deploy/ci/Dockerfile.postgres-runtime-source',
            '--tag "$TEST_LEGACY_POSTGRES_IMAGE"',
            '--file Dockerfile.rabbitmq --tag "$TEST_RABBITMQ_IMAGE"',
            '--file Dockerfile.rabbitmq-upgrade --tag "$TEST_RABBITMQ_UPGRADE_IMAGE"',
            '--file Dockerfile.release-verifier --tag "$TEST_RELEASE_VERIFIER_IMAGE"',
            "run: timeout --signal=TERM --kill-after=30s 45m deploy/ci/run-postgres-runtime-migration-e2e.sh",
            "docker network create --driver bridge --internal",
            'docker create \\\n',
            "--tmpfs /code/_storage:rw,noexec,nosuid,nodev",
            "--tmpfs /run/backupsheep-test-tmp:rw,exec,nosuid,nodev,size=2g,mode=0700,uid=10001,gid=10001",
            '--workdir /code',
            '--env PYTHONPATH=/code',
            '--env TMPDIR=/run/backupsheep-test-tmp',
            'source=$GITHUB_WORKSPACE/apps/tests,target=/code/apps/tests,readonly',
            'docker start --attach "$TEST_APPLICATION_CONTAINER"',
            'BACKUPSHEEP_ARTIFACT_ENCRYPTION_MODE=bse1',
            'BACKUPSHEEP_ARTIFACT_ENTERPRISE_MODE=true',
            'BACKUPSHEEP_ARTIFACT_ALLOW_LEGACY_RESTORE=false',
            '"$TEST_APP_IMAGE" python manage.py migrate --plan',
            "--read-only",
            "--cap-drop ALL",
            "--security-opt no-new-privileges:true",
            "BACKUPSHEEP_ARTIFACT_ENCRYPTION_MODE=legacy-only",
            "BACKUPSHEEP_ARTIFACT_ENTERPRISE_MODE=false",
            "BACKUPSHEEP_ARTIFACT_ALLOW_LEGACY_RESTORE=true",
            "python bruno/scripts/validate_collection.py",
            "python docs/enterprise/tools/validate_docs.py",
            "python manage.py test apps.tests apps.console.onboarding \\",
            "--testrunner=apps.tests.sharding.ShardedTestRunner \\",
            "--exclude-tag=requires_host_git --noinput",
            "Unexpected Git executable in the production application image.",
            "if: ${{ always() }}",
        ):
            with self.subTest(required=required):
                self.assertIn(required, gate)
        # apps.tests already includes these modules; a separate pass only repeated
        # their ~33 minutes of shell-driven tests.
        for module in (
            "apps.tests.test_installer_security",
            "apps.tests.test_compose_wrapper_security",
            "apps.tests.test_docker_preflight_command",
        ):
            with self.subTest(module=module):
                self.assertNotIn(module, gate)

        self.assertNotIn("--network-alias database", gate)
        self.assertNotIn("--env DB_HOST=database", gate)

        self.assertEqual(gate.count("docker build --pull --no-cache"), 8)
        self.assertNotIn("continue-on-error", gate)
        self.assertNotIn("--privileged", gate)
        self.assertNotIn("docker.sock", gate)
        self.assertNotIn("docker cp", gate)
        self.assertNotIn("target=/workspace", gate)
        self.assertNotIn('echo "$database_password"', gate)
        self.assertNotIn("set -x", gate)

    def test_supply_chain_ci_tests_every_change_and_rehearses_releases_separately(self):
        workflow = (
            ROOT / ".github" / "workflows" / "supply-chain-security.yml"
        ).read_text(encoding="utf-8")
        gate, rest = workflow.split("  application-security-regression:\n", 1)[1].split(
            "\n  release-assurance:\n", 1
        )
        assurance, tests = rest.split("\n  application-tests:\n", 1)

        # Branch protection counts a skipped check as passed, so the required job has
        # to run when a shard fails and then fail itself.
        self.assertIn("name: Full application/security regression gate", gate)
        self.assertIn("needs: application-tests", gate)
        self.assertIn("if: ${{ always() }}", gate)
        self.assertIn('run: test "$TESTS_RESULT" = success', gate)

        tests_header = tests.split("    steps:\n", 1)[0]
        self.assertNotIn("    if:", tests_header)
        self.assertIn("shard: [1, 2, 3, 4]", tests_header)
        self.assertIn('TEST_SHARD: "${{ matrix.shard }}/4"', tests_header)

        self.assertIn(
            "    if: >-\n"
            "      github.event_name == 'schedule' ||\n"
            "      github.event_name == 'workflow_dispatch' ||\n"
            "      startsWith(github.ref, 'refs/tags/')\n",
            assurance,
        )
        self.assertNotIn("manage.py test", assurance)

    def test_supply_chain_ci_exercises_the_real_rabbitmq_transition_entrypoint(self):
        workflow = (
            ROOT / ".github" / "workflows" / "supply-chain-security.yml"
        ).read_text(encoding="utf-8")
        harness = (
            ROOT / "deploy" / "ci" / "run-rabbitmq-entrypoint-transition-e2e.sh"
        ).read_text(encoding="utf-8")
        harness_call = "deploy/ci/run-rabbitmq-entrypoint-transition-e2e.sh"

        self.assertEqual(workflow.count(harness_call), 1)
        for version_probe in (
            '--entrypoint rabbitmqctl "$TEST_RABBITMQ_IMAGE" version',
            '--entrypoint rabbitmqctl "$TEST_RABBITMQ_UPGRADE_IMAGE" version',
        ):
            with self.subTest(version_probe=version_probe):
                self.assertLess(
                    workflow.index(version_probe),
                    workflow.index(harness_call),
                )
        self.assertLess(
            workflow.index(harness_call),
            workflow.index('"$TEST_RELEASE_VERIFIER_IMAGE" version'),
        )
        self.assertIn("timeout --signal=TERM --kill-after=10s 5m", workflow)

        for required in (
            "deploy/rabbitmq/entrypoint.sh",
            "deploy/rabbitmq/volume-init.sh",
            "--network none",
            "--read-only",
            "--user 100:101",
            "--cap-drop ALL",
            "--security-opt no-new-privileges:true",
            "--pids-limit 64",
            "--memory 256m",
            "--memory-swap 256m",
            "--tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
            "--tmpfs /run/backupsheep-rabbitmq:rw,noexec,nosuid,nodev,size=1m",
            "target=/usr/local/bin/docker-entrypoint.sh,readonly",
            "docker volume create \\",
            "docker volume rm",
            "com.backupsheep.ci-cleanup-token",
            "od -An -N32 -tx1 /dev/urandom",
            "steady-unattested",
            "malformed-target",
            "transition42-empty",
            "transition42-legacy",
            "transition43-empty",
            "transition43-legacy",
            "steady43-no-witness",
            "steady43-final",
            "assert_final_witness_v2",
            '"version=2"',
            '"node_host=rabbitmq"',
            "legacy-exact",
            "legacy-v1-wrong-host",
            "init-legacy",
            "finalize-legacy",
            "finalize-final-only",
            "finalize-transition",
            "RabbitMQ fresh initialization refuses a nonempty data volume without a witness.",
            "RabbitMQ transition finalization refuses an empty data volume.",
            "resume-absent",
            "resume-pending",
            "resume-malformed",
            "resume-final",
            "resume-both",
            "backupsheep-rabbitmq-volume-init resume",
            "chmod 0700 /var/lib/rabbitmq",
            "RabbitMQ pending volume identity witness is missing.",
            "RabbitMQ pending volume identity witness is invalid.",
            "RabbitMQ volume identity has both final and pending records.",
            "BACKUPSHEEP_RABBITMQ_DATA_GENERATION=4.3",
            "BACKUPSHEEP_RABBITMQ_TRANSITION_TARGET=$target",
            "__BACKUPSHEEP_RABBITMQ_VENDOR_ENTRYPOINT_REACHED__",
        ):
            with self.subTest(required=required):
                self.assertIn(required, harness)

        self.assertNotIn("--privileged", harness)
        self.assertNotIn("--user 0", harness)

    def test_postgres_healthcheck_authenticates_with_the_file_secret(self):
        database = self.service_block("db")
        self.assertIn("cat /run/secrets/db_bootstrap_password", database)
        self.assertIn("--host=127.0.0.1", database)
        self.assertIn("--command='SELECT 1'", database)
        self.assertNotIn('test: ["CMD-SHELL", "pg_isready', database)

    def test_postgres_runtime_boundaries_reject_unsafe_database_names(self):
        self.assertEqual(
            self.compose.count("${DB_NAME:?DB_NAME is required}"),
            2,
        )
        boundaries = (
            ROOT / "deploy" / "postgres" / "entrypoint.sh",
            ROOT / "deploy" / "postgres" / "storage-witness.sh",
        )
        for boundary in boundaries:
            for database_name in (
                "",
                "postgres",
                "template0",
                "template1",
                "Tenant",
                "tenant-name",
                "ténant",
                "1tenant",
                "a" * 64,
            ):
                with self.subTest(boundary=boundary.name, database_name=database_name):
                    environment = os.environ.copy()
                    environment["POSTGRES_DB"] = database_name
                    result = subprocess.run(
                        [str(boundary)],
                        cwd=ROOT,
                        env=environment,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 64, result.stderr)
                    self.assertIn(
                        "POSTGRES_DB must be a non-system lowercase PostgreSQL "
                        "database identifier",
                        result.stderr,
                    )

            environment = os.environ.copy()
            environment["POSTGRES_DB"] = "backupsheep"
            accepted = subprocess.run(
                [str(boundary)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(accepted.returncode, 64, accepted.stderr)
            self.assertNotIn("POSTGRES_DB must be", accepted.stderr)

    def test_compose_uses_supported_pinned_broker_without_guest_defaults(self):
        stateful_runtime = self.compose.split(
            "x-stateful-runtime: &stateful-runtime\n", 1
        )[1].split("\nx-egress-network:", 1)[0]
        self.assertIn("pull_policy: never", stateful_runtime)
        self.assertIn(
            "BACKUPSHEEP_RABBITMQ_IMAGE:-backupsheep-rabbitmq:local",
            self.compose,
        )
        self.assertIn("dockerfile: Dockerfile.rabbitmq", self.service_block("rabbitmq"))
        self.assertNotIn("RABBITMQ_DEFAULT_PASS:", self.compose)
        self.assertIn(
            "/run/secrets/rabbitmq_bootstrap_password",
            (ROOT / "deploy" / "rabbitmq" / "entrypoint.sh").read_text(
                encoding="utf-8"
            ),
        )
        self.assertIn("/run/secrets/rabbitmq_app_password", self.compose)
        self.assertIn(
            "exec /usr/local/bin/docker-entrypoint.sh rabbitmq-server",
            (ROOT / "deploy" / "rabbitmq" / "entrypoint.sh").read_text(
                encoding="utf-8"
            ),
        )
        provisioner = (ROOT / "deploy" / "rabbitmq" / "provision.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('add_user "$user" "$hash" --pre-hashed-password', provisioner)
        self.assertIn('stored_password_hash "$user"', provisioner)
        self.assertIn("rabbit_password_hashing_sha256", provisioner)
        self.assertNotIn("rabbitmq_password:/run/secrets/rabbitmq_password", self.compose)
        self.assertIn(
            '["CMD-SHELL", "rabbitmq-diagnostics -q -n \\"$${RABBITMQ_NODENAME}\\" ping"]',
            self.service_block("rabbitmq"),
        )
        self.assertIn("start_period: 30s", self.compose)
        self.assertNotIn("guest:guest", self.compose)

    def test_existing_broker_upgrade_has_a_pinned_compatible_hop(self):
        overlay = (
            ROOT / "deploy" / "rabbitmq" / "upgrade-4.2.9.compose.yml"
        ).read_text(encoding="utf-8")
        transition_43 = (
            ROOT / "deploy" / "rabbitmq" / "transition-4.3.compose.yml"
        ).read_text(encoding="utf-8")
        volume_init = (
            ROOT / "deploy" / "rabbitmq" / "volume-init.sh"
        ).read_text(encoding="utf-8")
        wrapper = (ROOT / "backupsheep-compose").read_text(encoding="utf-8")
        guide = (ROOT / "docs" / "guides" / "rabbitmq-upgrade.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "BACKUPSHEEP_RABBITMQ_UPGRADE_IMAGE:-backupsheep-rabbitmq-upgrade:local",
            overlay,
        )
        self.assertIn("dockerfile: Dockerfile.rabbitmq-upgrade", overlay)
        for transition in (overlay, transition_43):
            self.assertIn("backupsheep-rabbitmq-entrypoint", transition)
            self.assertIn('"transition"', transition)
            self.assertIn("secrets: !reset []", transition)
            self.assertIn("networks: !reset []", transition)
            self.assertIn("network_mode: none", transition)
            self.assertIn('restart: "no"', transition)
            self.assertIn("90-legacy-source.conf", transition)
        self.assertIn("finalize-transition", wrapper)
        self.assertIn("finalize-transition", volume_init)
        self.assertIn(
            "fresh initialization refuses a nonempty data volume without a witness",
            volume_init,
        )
        self.assertNotIn("finalize-transition", self.service_block("rabbitmq-volume-init"))
        self.assertIn("must not be started directly", guide)
        self.assertIn("raw `docker compose`", guide)
        self.assertIn("3.13.x to 4.2.x", guide)

    def test_local_rabbitmq_attestation_reads_the_installed_apk_versions(self):
        wrapper = (ROOT / "backupsheep-compose").read_text(encoding="utf-8")

        self.assertNotIn('apk info -v libcrypto3', wrapper)
        self.assertNotIn('apk info -v libssl3', wrapper)
        self.assertEqual(
            wrapper.count(
                "apk info -v 2>/dev/null | grep -Fxq libcrypto3-3.5.8-r0"
            ),
            2,
        )
        self.assertEqual(
            wrapper.count(
                "apk info -v 2>/dev/null | grep -Fxq libssl3-3.5.8-r0"
            ),
            2,
        )

    def test_compose_bounds_logs_and_isolates_backend(self):
        self.assertEqual(self.compose.count("logging: *default-logging"), 17)
        self.assertIn("max-size: \"${DOCKER_LOG_MAX_SIZE:-10m}\"", self.compose)
        self.assertEqual(self.compose.count(": *internal-network"), 19)
        self.assertEqual(self.compose.count(": *egress-network"), 6)
        self.assertIn("com.docker.network.bridge.enable_icc: \"false\"", self.compose)

    def test_application_image_and_compose_drop_runtime_privileges(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        entrypoint = (ROOT / "init.sh").read_text(encoding="utf-8")
        env_sample = (ROOT / ".env_sample").read_text(encoding="utf-8")

        for uid in range(10001, 10009):
            with self.subTest(uid=uid):
                self.assertIn(f"useradd --uid {uid} --gid {uid}", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("/code/_storage", dockerfile)
        self.assertIn("/backups", dockerfile)
        self.assertIn("/code/static", dockerfile)
        self.assertIn("umask 077", entrypoint)
        self.assertEqual(self.compose.count("<<: *app-runtime"), 12)
        self.assertIn('user: "10001:10001"', self.compose)
        self.assertIn("pull_policy: never", self.compose)
        self.assertIn("read_only: true", self.compose)
        self.assertGreaterEqual(self.compose.count("cgroup: private"), 2)
        self.assertNotIn("pid: host", self.compose)
        self.assertIn("privileged: false", self.compose)
        self.assertIn("pids_limit: \"${BACKUPSHEEP_PIDS_LIMIT:-512}\"", self.compose)
        self.assertIn("cap_drop:\n    - ALL", self.compose)
        self.assertIn("security_opt:\n    - no-new-privileges:true", self.compose)
        self.assertIn("init: true", self.compose)
        self.assertIn(
            "/run/backupsheep:rw,noexec,nosuid,nodev,size=16m,"
            "mode=0700,uid=10001,gid=10001",
            self.compose,
        )
        self.assertNotIn("/code/static:rw", self.compose)
        self.assertIn("BACKUPSHEEP_PIDS_LIMIT=512", env_sample)
        self.assertNotIn('entrypoint: ["celery"', self.compose)
        self.assertNotIn('entrypoint: ["python", "manage.py", "migrate"', self.compose)
        for capability_set in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            self.assertIn(f'require_all_zero "$capability_set"', entrypoint)
        self.assertIn("require_mount / any ro", entrypoint)
        self.assertIn("/sys/fs/cgroup/pids.max", entrypoint)
        self.assertIn("/sys/fs/cgroup/memory.max", entrypoint)
        self.assertIn("/sys/fs/cgroup/cpu.max", entrypoint)
        self.assertIn("cgroup limit is missing or unlimited", entrypoint)
        self.assertIn("max_pids='4096'", entrypoint)
        self.assertIn("max_memory_bytes='34359738368'", entrypoint)
        self.assertIn("max_cpu_cores='32'", entrypoint)
        self.assertIn("immutable container ceiling", entrypoint)
        self.assertIn("the deployment preflight did not pass", entrypoint)

    def test_runtime_backup_work_directory_is_never_a_git_candidate(self):
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("/_storage/", gitignore)

    def test_every_application_role_uses_one_explicit_image_reference(self):
        image_reference = 'image: "${BACKUPSHEEP_IMAGE:-backupsheep:local}"'
        self.assertEqual(self.compose.count(image_reference), 12)
        self.assertNotIn("backupsheep:latest", self.compose)

        env_sample = (ROOT / ".env_sample").read_text(encoding="utf-8")
        self.assertIn("BACKUPSHEEP_IMAGE=backupsheep:local", env_sample)
        self.assertIn(
            "BACKUPSHEEP_POSTGRES_IMAGE=backupsheep-postgres:local", env_sample
        )
        self.assertIn("BACKUPSHEEP_INSTALLATION_ID=''", env_sample)

    def test_every_compose_resource_has_an_installation_identity(self):
        self.assertIn(
            "com.backupsheep.installation-id: "
            '"${BACKUPSHEEP_INSTALLATION_ID:?',
            self.compose,
        )
        self.assertEqual(self.compose.count("labels: *installation-labels"), 5)
        self.assertIn("source: installation_identity", self.service_block("app"))

    def test_provider_mutating_roles_require_an_explicit_profile_and_preflight(self):
        operation_workers = (
            "worker-cloud",
            "worker-database",
            "worker-files",
            "worker-storage",
            "worker-logs",
            "beat",
        )
        operation_guards = (
            "cloud-egress-guard",
            "database-egress-guard",
            "files-egress-guard",
            "storage-egress-guard",
            "logs-egress-guard",
        )
        self.assertEqual(
            self.compose.count('profiles: ["operations"]'),
            len(operation_workers) + len(operation_guards),
        )
        for service in (*operation_workers, *operation_guards):
            with self.subTest(service=service):
                block = self.service_block(service)
                self.assertIn('profiles: ["operations"]', block)

        for service in operation_workers:
            with self.subTest(preflight_dependency=service):
                block = self.service_block(service)
                self.assertIn(
                    "preflight:\n        condition: service_completed_successfully",
                    block,
                )

        # Guards have restart:no and therefore must not race peer service-name
        # creation on their only startup attempt.
        for service in ("app-egress-guard", *operation_guards):
            with self.subTest(peer_readiness_dependency=service):
                block = self.service_block(service)
                self.assertIn(
                    "db:\n        condition: service_healthy", block
                )
                self.assertIn(
                    "rabbitmq:\n        condition: service_healthy", block
                )

        for service in (
            "db",
            "rabbitmq-volume-init",
            "rabbitmq",
            "rabbitmq-provision",
            "staging-provision",
            "db-provision",
            "migrate",
            "db-seal",
            "preflight",
            "app-egress-guard",
            "app",
        ):
            with self.subTest(core_service=service):
                self.assertNotIn("profiles:", self.service_block(service))

    def test_preflight_is_a_core_one_shot_fail_closed_gate(self):
        preflight = self.service_block("preflight")
        app = self.service_block("app")
        self.assertIn(
            'command: ["python", "manage.py", "docker_preflight"]', preflight
        )
        self.assertIn('restart: "no"', preflight)
        self.assertIn("preflight-database", preflight)
        self.assertIn("preflight-broker", preflight)
        self.assertIn(
            "preflight:\n        condition: service_completed_successfully", app
        )

    def test_migrate_one_shot_rechecks_artifact_provider_rows_every_run(self):
        migrate = self.service_block("migrate")
        self.assertIn(
            'command: ["python", "manage.py", "migrate_and_verify_artifact_provider"]',
            migrate,
        )
        self.assertNotIn('command: ["python", "manage.py", "migrate"]', migrate)

    def test_manual_production_install_uses_fresh_artifact_provider_proof(self):
        guide = (ROOT / "docs" / "guides" / "installation.md").read_text(
            encoding="utf-8"
        )
        manual = guide.split("## Manual process installation (advanced)", 1)[1]
        migration_command = (
            "BACKUPSHEEP_RUNTIME_ROLE=migration "
            "\\\n  python manage.py migrate_and_verify_artifact_provider"
        )
        self.assertIn(migration_command, manual)
        self.assertNotIn("python manage.py migrate --noinput", manual)
        self.assertIn("Generation `1-pending-empty`", manual)
        self.assertIn("rollback transaction are installer-owned", manual)

    def test_installation_secrets_are_files_not_inspectable_environment_values(self):
        secrets = self.compose.split("\nsecrets:\n", 1)[1]
        for name in (
            "django_secret_key",
            "db_bootstrap_password",
            "db_migrator_password",
            "db_app_password",
            "db_preflight_password",
            "db_beat_password",
            "db_cloud_password",
            "db_database_password",
            "db_files_password",
            "db_storage_password",
            "db_logs_password",
            "rabbitmq_bootstrap_password",
            "rabbitmq_app_password",
            "rabbitmq_preflight_password",
            "rabbitmq_beat_password",
            "rabbitmq_cloud_password",
            "rabbitmq_database_password",
            "rabbitmq_files_password",
            "rabbitmq_storage_password",
            "rabbitmq_logs_password",
            "onboarding_token",
            "ssh_managed_database_private_key",
            "ssh_managed_files_private_key",
            "artifact_local_file_database_keyring",
            "artifact_local_file_files_keyring",
        ):
            with self.subTest(secret=name):
                self.assertIn(
                    f"file: ${{BACKUPSHEEP_SECRETS_DIR:-.secrets}}/{name}",
                    secrets,
                )
        self.assertNotRegex(secrets, r"(?m)^  db_password:")
        self.assertNotIn("environment:", secrets)

        secret_environment = self.compose.split(
            "x-app-secret-environment: &app-secret-environment\n", 1
        )[1].split("\nx-app-secrets:", 1)[0]
        for variable in (
            "DJANGO_SECRET_KEY",
            "DB_PASSWORD",
            "RABBITMQ_PASSWORD",
            "ONBOARDING_INSTALL_TOKEN",
            "DATABASE_URL",
            "CELERY_BROKER_URL",
            "BACKUPSHEEP_SECRETS",
        ):
            with self.subTest(blanked_variable=variable):
                self.assertIn(f'{variable}: ""', secret_environment)
        self.assertIn(
            "DJANGO_SETTINGS_MODULE: backupsheep.settings", secret_environment
        )
        for variable in (
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "SSLKEYLOGFILE",
        ):
            with self.subTest(blanked_loader_variable=variable):
                self.assertIn(f'{variable}: ""', secret_environment)

        app = self.service_block("app")
        self.assertIn("ONBOARDING_INSTALL_TOKEN_SECRET_FILE", app)
        for service in (
            "db-provision",
            "migrate",
            "preflight",
            "worker-cloud",
            "worker-database",
            "worker-files",
            "worker-storage",
            "worker-logs",
            "beat",
        ):
            with self.subTest(no_onboarding_secret=service):
                self.assertNotIn(
                    "ONBOARDING_INSTALL_TOKEN_SECRET_FILE",
                    self.service_block(service),
                )

    def test_optional_integration_credentials_are_scoped_to_actual_consumers(self):
        secret_environment = self.compose.split(
            "x-app-secret-environment: &app-secret-environment\n", 1
        )[1].split("\nx-stateful-runtime:", 1)[0]
        for variable in OPTIONAL_INTEGRATION_CREDENTIALS:
            with self.subTest(globally_blanked=variable):
                self.assertIn(f'{variable}: ""', secret_environment)

        for service, allowed in INTEGRATION_CREDENTIAL_ALLOWLIST.items():
            service_environment = self.service_block(service)
            for variable in OPTIONAL_INTEGRATION_CREDENTIALS:
                interpolation = f'{variable}: "${{{variable}:-}}"'
                with self.subTest(service=service, variable=variable):
                    if variable in allowed:
                        self.assertIn(interpolation, service_environment)
                    else:
                        self.assertNotIn(interpolation, service_environment)

        entrypoint = (ROOT / "init.sh").read_text(encoding="utf-8")
        self.assertIn("reject_credential_group()", entrypoint)
        for group in (
            "log-archive",
            "email/notification",
            "cloud-provider application",
            "Basecamp application",
            "storage-provider application",
        ):
            with self.subTest(runtime_enforced_group=group):
                self.assertIn(f"reject_credential_group '{group}'", entrypoint)
        self.assertIn(
            "$runtime_role must not receive $rejected_group credentials",
            entrypoint,
        )

    def test_application_services_use_an_explicit_environment_allowlist(self):
        for service in INTEGRATION_CREDENTIAL_ALLOWLIST:
            with self.subTest(service=service):
                self.assertNotIn("env_file:", self.service_block(service))

        sample_keys = {
            match.group(1)
            for line in (ROOT / ".env_sample").read_text(encoding="utf-8").splitlines()
            if (match := re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line))
        }
        reviewed_keys = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)", self.compose))
        reviewed_keys.update(
            re.findall(r"^\s+([A-Z][A-Z0-9_]*):", self.compose, re.MULTILINE)
        )
        # These values are installer/wrapper evidence, bootstrap state, or inputs to
        # separately approved overlays. They must remain absent from the base
        # application-container environment rather than being interpolated merely to
        # satisfy this completeness check.
        installer_only_keys = {
            "BACKUPSHEEP_IMAGE_MODE",
            "BACKUPSHEEP_INSTALLATION_BOOTSTRAP_STATE",
            "BACKUPSHEEP_RABBITMQ_UPGRADE_IMAGE",
            "BACKUPSHEEP_RABBITMQ_LEGACY_SOURCE_IMAGE",
            "BACKUPSHEEP_RELEASE_APP_IMAGE",
            "BACKUPSHEEP_RELEASE_DESCRIPTOR_SHA256",
            "BACKUPSHEEP_RELEASE_EGRESS_IMAGE",
            "BACKUPSHEEP_RELEASE_POSTGRES_IMAGE",
            "BACKUPSHEEP_RELEASE_RABBITMQ_IMAGE",
            "BACKUPSHEEP_RELEASE_RABBITMQ_UPGRADE_IMAGE",
            "BACKUPSHEEP_RELEASE_SOURCE_COMMIT",
            "BACKUPSHEEP_RELEASE_TAG",
        }
        # This compatibility-only path is deliberately unavailable in stock Compose;
        # managed SSH trust is materialized per operation from PostgreSQL instead.
        self.assertEqual(
            sample_keys - reviewed_keys,
            {
                "SSH_KNOWN_HOSTS_PATH",
                "BACKUPSHEEP_POSTGRES_RETIRED_IMAGE_ID",
                *installer_only_keys,
            },
        )
        self.assertNotIn("BACKUPSHEEP_UNREVIEWED_SECRET", reviewed_keys)

    def test_rendered_compose_model_does_not_bleed_integration_canaries(self):
        """Exercise real .env interpolation without attaching it to a service."""

        if shutil.which("docker") is None:
            self.skipTest("Docker Compose is unavailable in this test environment")
        version = subprocess.run(
            ["docker", "compose", "version"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if version.returncode != 0:
            self.skipTest("Docker Compose v2 is unavailable in this test environment")

        environment = os.environ.copy()
        credential_fixture = (
            ROOT
            / "apps"
            / "tests"
            / "fixtures"
            / "compose-credential-render.env"
        )
        canaries = {
            variable: "credential-canary"
            for variable in OPTIONAL_INTEGRATION_CREDENTIALS
        }
        for line in credential_fixture.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#") and "=" in line:
                environment.pop(line.split("=", 1)[0], None)
        rendered = subprocess.run(
            [
                "docker",
                "compose",
                "--env-file",
                str(credential_fixture),
                "--file",
                str(ROOT / "docker-compose.yml"),
                "--profile",
                "operations",
                "config",
                "--format",
                "json",
            ],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        model = json.loads(rendered.stdout)
        for service, allowed in INTEGRATION_CREDENTIAL_ALLOWLIST.items():
            service_environment = model["services"][service]["environment"]
            self.assertEqual(
                service_environment.get("BASECAMP_INTEGRATION_ENABLED"), "true"
            )
            for variable, canary in canaries.items():
                with self.subTest(rendered_service=service, variable=variable):
                    expected = canary if variable in allowed else ""
                    self.assertEqual(service_environment.get(variable), expected)
            self.assertNotIn("BACKUPSHEEP_UNREVIEWED_SECRET", service_environment)
            for variable in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
            ):
                with self.subTest(rendered_service=service, proxy_hook=variable):
                    self.assertEqual(service_environment.get(variable), "")

        for guard in (
            "app-egress-guard",
            "cloud-egress-guard",
            "database-egress-guard",
            "files-egress-guard",
            "storage-egress-guard",
            "logs-egress-guard",
        ):
            with self.subTest(rendered_guard=guard):
                guard_environment = model["services"][guard]["environment"]
                self.assertEqual(
                    guard_environment["BACKUPSHEEP_EGRESS_POLICY_GENERATION"], "2"
                )
                self.assertEqual(guard_environment["BACKUPSHEEP_EGRESS_MODE"], "deny")
                self.assertEqual(guard_environment["BACKUPSHEEP_EGRESS_ALLOW_IPV4"], "")
                self.assertEqual(guard_environment["BACKUPSHEEP_EGRESS_ALLOW_IPV6"], "")
                self.assertEqual(
                    guard_environment[
                        "BACKUPSHEEP_EGRESS_ALLOW_IPV4_TCP_ENDPOINTS"
                    ],
                    "",
                )
                self.assertEqual(
                    guard_environment[
                        "BACKUPSHEEP_EGRESS_ALLOW_IPV6_TCP_ENDPOINTS"
                    ],
                    "",
                )
                self.assertEqual(
                    guard_environment["BACKUPSHEEP_EGRESS_ALLOW_DNS_NAMES"], ""
                )

    def test_database_bootstrap_migrator_and_runtime_identities_are_separated(self):
        database = self.service_block("db")
        provisioner = self.service_block("db-provision")
        migrator = self.service_block("migrate")
        sealer = self.service_block("db-seal")
        configuration_environment = self.compose.split(
            "x-app-configuration-environment: &app-configuration-environment\n", 1
        )[1].split("\nx-app-secret-environment:", 1)[0]

        for role_variable in (
            "DB_BOOTSTRAP_USER",
            "DB_MIGRATOR_USER",
            "DB_APP_USER",
            "DB_PREFLIGHT_USER",
            "DB_BEAT_USER",
            "DB_CLOUD_USER",
            "DB_DATABASE_USER",
            "DB_FILES_USER",
            "DB_STORAGE_USER",
            "DB_LOGS_USER",
        ):
            with self.subTest(shared_non_secret_role_name=role_variable):
                self.assertIn(f"  {role_variable}:", configuration_environment)
        self.assertNotIn("PASSWORD", configuration_environment)

        self.assertIn(
            "POSTGRES_USER: ${DB_BOOTSTRAP_USER:-backupsheep_bootstrap}",
            database,
        )
        self.assertIn("POSTGRES_PASSWORD_FILE: /run/secrets/db_bootstrap_password", database)
        self.assertNotIn("db_migrator_password", database)
        self.assertNotIn("- db_password\n", database)

        self.assertIn(
            'command: ["python", "-m", "backupsheep.database_identity", "provision"]',
            provisioner,
        )
        self.assertIn(
            'BACKUPSHEEP_DATABASE_IDENTITY_GENERATION: "3"', provisioner
        )
        self.assertIn("DB_HOST: db", provisioner)
        self.assertIn('DB_PORT: "5432"', provisioner)
        for secret_name in (
            "db_bootstrap_password",
            "db_migrator_password",
            "db_app_password",
            "db_preflight_password",
            "db_beat_password",
            "db_cloud_password",
            "db_database_password",
            "db_files_password",
            "db_storage_password",
            "db_logs_password",
        ):
            self.assertIn(f"- {secret_name}", provisioner)
            self.assertIn(f"- {secret_name}", sealer)
        self.assertNotIn("- db_password\n", provisioner)
        self.assertNotIn("- db_password\n", sealer)
        self.assertNotIn("django_secret_key", provisioner)
        self.assertNotIn("rabbitmq_password", provisioner)
        self.assertIn("- provision-database", provisioner)
        self.assertNotIn("- migrate-database", provisioner)
        self.assertIn(
            'command: ["python", "-m", "backupsheep.database_identity", "seal"]',
            sealer,
        )
        self.assertIn(
            "migrate:\n        condition: service_completed_successfully", sealer
        )

        self.assertIn(
            'DB_USER: "${DB_MIGRATOR_USER:-backupsheep_migrator}"', migrator
        )
        self.assertIn("DB_PASSWORD_FILE: /run/secrets/db_migrator_password", migrator)
        self.assertNotIn("db_bootstrap_password", migrator)
        self.assertIn(
            "db-provision:\n        condition: service_completed_successfully",
            migrator,
        )

        runtime_identities = {
            "preflight": "preflight",
            "app": "app",
            "worker-cloud": "cloud",
            "worker-database": "database",
            "worker-files": "files",
            "worker-storage": "storage",
            "worker-logs": "logs",
            "beat": "beat",
        }
        for service, lane in runtime_identities.items():
            with self.subTest(runtime_service=service):
                block = self.service_block(service)
                self.assertNotIn("db_bootstrap_password", block)
                self.assertNotIn("db_migrator_password", block)
                self.assertIn(
                    f'DB_USER: "${{DB_{lane.upper()}_USER:-backupsheep_{lane}}}"',
                    block,
                )
                self.assertIn(
                    f"DB_PASSWORD_FILE: /run/secrets/db_{lane}_password", block
                )

    def test_stateful_services_are_unpublished_and_minimally_privileged(self):
        for service in ("db", "rabbitmq"):
            with self.subTest(service=service):
                block = self.service_block(service)
                self.assertNotIn("ports:", block)
                self.assertIn("<<: *stateful-runtime", block)
                self.assertIn("pids_limit:", block)
                self.assertIn("mem_limit:", block)
                self.assertIn("cpus:", block)

        stateful = self.compose.split(
            "x-stateful-runtime: &stateful-runtime\n", 1
        )[1].split("\nx-egress-network:", 1)[0]
        self.assertIn("read_only: true", stateful)
        self.assertIn("cap_drop:\n    - ALL", stateful)
        self.assertNotIn("cap_add:", stateful)
        database = self.service_block("db")
        self.assertIn('user: "70:70"', database)
        self.assertNotIn("cap_add:", database)
        rabbitmq = self.service_block("rabbitmq")
        self.assertIn('user: "100:101"', rabbitmq)
        self.assertNotIn("cap_add:", rabbitmq)
        self.assertNotIn("SYS_ADMIN", rabbitmq)
        self.assertNotIn("NET_ADMIN", rabbitmq)
        self.assertNotIn("init: true", stateful)

        volume_init = self.service_block("rabbitmq-volume-init")
        self.assertIn('user: "100:101"', volume_init)
        self.assertIn("network_mode: none", volume_init)
        self.assertIn('restart: "no"', volume_init)
        self.assertNotIn("cap_add:", volume_init)
        self.assertIn("backupsheep-rabbitmq-volume-init", volume_init)

    def test_role_networks_prevent_worker_to_worker_lateral_reachability(self):
        role_networks = {}
        role_guards = {
            "app": "app-egress-guard",
            "worker-cloud": "cloud-egress-guard",
            "worker-database": "database-egress-guard",
            "worker-files": "files-egress-guard",
            "worker-storage": "storage-egress-guard",
            "worker-logs": "logs-egress-guard",
        }
        for service, guard in role_guards.items():
            block = self.service_block(guard)
            networks = block.split("\n    networks:\n", 1)[1]
            role_networks[service] = set(
                re.findall(r"^      ([a-z][a-z0-9-]+):(?: .*)?$", networks, re.MULTILINE)
            )
            self.assertEqual(len(role_networks[service]), 3)
            self.assertIn("gw_priority: 1", networks)
            self.assertIn(
                f"network_mode: service:{guard}", self.service_block(service)
            )

        services = tuple(role_networks)
        for index, left in enumerate(services):
            for right in services[index + 1 :]:
                with self.subTest(left=left, right=right):
                    self.assertTrue(role_networks[left].isdisjoint(role_networks[right]))

    def test_egress_guards_allow_only_exact_internal_peer_tcp_tuples(self):
        entrypoint = (ROOT / "deploy" / "egress" / "entrypoint.sh").read_text(
            encoding="utf-8"
        )
        dns_proxy = (ROOT / "deploy" / "egress" / "dns-proxy.c").read_text(
            encoding="utf-8"
        )
        dns_forwarder = (
            ROOT / "deploy" / "egress" / "dns-forwarder.c"
        ).read_text(encoding="utf-8")
        dockerfile = (ROOT / "Dockerfile.egress").read_text(encoding="utf-8")
        application_dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        egress_harness = (
            ROOT / "deploy" / "egress" / "test-policy.sh"
        ).read_text(encoding="utf-8")
        healthcheck = (ROOT / "deploy" / "egress" / "healthcheck.sh").read_text(
            encoding="utf-8"
        )
        workload_healthcheck = (
            ROOT / "deploy" / "egress" / "workload-healthcheck.py"
        ).read_text(encoding="utf-8")
        self.assertTrue(
            workload_healthcheck.startswith("#!/usr/local/bin/python3\n")
        )
        self.assertNotIn('oifname != "%s" accept', entrypoint)
        self.assertNotIn("'flush ruleset'", entrypoint)
        self.assertIn("Docker owns the embedded-DNS plumbing", entrypoint)
        self.assertIn(
            "oifname . ip daddr . tcp dport @internal_ipv4 accept", entrypoint
        )
        self.assertIn(
            "oifname . ip6 daddr . tcp dport @internal_ipv6 accept", entrypoint
        )
        self.assertIn(
            "peer must use a dedicated non-default internal interface", entrypoint
        )
        self.assertIn("peer must be directly connected", entrypoint)
        self.assertIn(
            "Flush and add operations in one nft batch are one atomic", entrypoint
        )
        self.assertIn("flags timeout; timeout %ss", entrypoint)
        self.assertIn("set strict_workload_lease { type uid; flags timeout", entrypoint)
        self.assertIn("Renew on every complete observation", entrypoint)
        self.assertIn("short-lived proof", entrypoint)
        self.assertIn(
            'timeout --foreground -s KILL 1 getent "$database" "$peer_host"',
            entrypoint,
        )
        self.assertIn("$(($1 * 3 + 12))", entrypoint)
        self.assertIn(
            '[ "$lease_seconds" -ge 15 ] && [ "$lease_seconds" -le 912 ]',
            healthcheck,
        )
        self.assertIn("hung-getent-fixture.sh", egress_harness)
        self.assertIn(
            "hung DNS left the egress guard healthy beyond its kernel lease",
            egress_harness,
        )
        self.assertIn(
            "timeout --version | grep -Fqx 'timeout (GNU coreutils) 9.7'",
            dockerfile,
        )
        self.assertIn(
            'com.backupsheep.egress.openssl-package-version="3.5.10-r0"',
            dockerfile,
        )
        self.assertEqual(dockerfile.count("libcrypto3=3.5.10-r0"), 2)
        self.assertEqual(dockerfile.count("libssl3=3.5.10-r0"), 2)
        self.assertEqual(
            dockerfile.count("grep -Fxq 'libcrypto3-3.5.10-r0'"), 2
        )
        self.assertEqual(dockerfile.count("grep -Fxq 'libssl3-3.5.10-r0'"), 2)
        self.assertIn(
            "meta skuid != 10020 meta skuid != @strict_workload_lease reject",
            entrypoint,
        )
        self.assertLess(
            entrypoint.index(
                "meta skuid != 10020 meta skuid != @strict_workload_lease reject"
            ),
            entrypoint.index(
                "ct direction reply ct state established,related accept"
            ),
        )
        output_chain = entrypoint.split("'  chain output {'", 1)[1].split(
            "'  chain input {'", 1
        )[0]
        self.assertNotIn(
            "printf '%s\\n' '    ct state established,related accept'", output_chain
        )
        self.assertIn("--bounding-set=-all,+net_admin", entrypoint)
        self.assertIn("must retain only NET_ADMIN", entrypoint)
        self.assertIn("exec env -i PATH=", entrypoint)
        self.assertIn("environment=minimal-shell-only", entrypoint)
        self.assertNotIn("/proc/1/environ", healthcheck)
        self.assertIn("environment=minimal-shell-only", healthcheck)
        self.assertIn("renewed_monotonic_seconds", healthcheck)
        self.assertIn('renewal_age=$((current_monotonic_seconds - renewed_monotonic_seconds))', healthcheck)
        self.assertIn('[ "$renewal_age" -ge 0 ] && [ "$renewal_age" -lt "$lease_seconds" ]', healthcheck)
        self.assertIn("ip daddr %s reject with icmpx", entrypoint)
        self.assertIn("chain dns_redirect", entrypoint)
        self.assertIn(
            "meta skuid != 10020 meta skuid != 10021 meta skuid != 10022",
            entrypoint,
        )
        self.assertIn("redirect to :1053", entrypoint)
        parser_udp_reply = (
            "meta skuid 10021 ip saddr 127.0.0.1 ip daddr 127.0.0.1 "
            "udp sport 1053 ct direction reply counter accept"
        )
        parser_tcp_reply = (
            "meta skuid 10021 ip saddr 127.0.0.1 ip daddr 127.0.0.1 "
            "tcp sport 1053 ct direction reply counter accept"
        )
        self.assertIn(parser_udp_reply, entrypoint)
        self.assertIn(parser_tcp_reply, entrypoint)
        self.assertNotIn(
            "meta skuid 10021 ip daddr 127.0.0.1 counter accept", entrypoint
        )
        for parser_reply in (parser_udp_reply, parser_tcp_reply):
            self.assertLess(
                entrypoint.index(parser_reply),
                entrypoint.index("meta skuid 10021 counter reject"),
            )
        for canary in (
            "TCP:WORKLOAD-TCP",
            "UDP:WORKLOAD-UDP",
            "PARSER-TCP",
            "PARSER-UDP",
        ):
            self.assertIn(canary, egress_harness)
        self.assertIn("legitimate redirected UDP DNS", egress_harness)
        self.assertIn("legitimate redirected TCP DNS", egress_harness)
        self.assertIn(
            'BACKUPSHEEP_EGRESS_ALLOW_DNS_NAMES is valid only in allowlist mode',
            entrypoint,
        )
        self.assertIn(
            'mode="${BACKUPSHEEP_EGRESS_MODE:-deny}"', entrypoint
        )
        self.assertIn(
            "allowlist mode requires at least one exact TCP endpoint", entrypoint
        )
        self.assertIn(
            "deny mode does not accept an outward TCP endpoint", entrypoint
        )
        self.assertIn("address-only egress allowlists are retired", entrypoint)
        self.assertIn("BACKUPSHEEP_EGRESS_POLICY_GENERATION=2 is required", entrypoint)
        self.assertIn("allowed_ipv4_tcp", entrypoint)
        self.assertIn("ip daddr . tcp dport @allowed_ipv4_tcp accept", entrypoint)
        self.assertIn("ct original proto-dst 53", entrypoint)
        self.assertIn("64:ff9b::/96", entrypoint)
        never_ipv6_definition = entrypoint.split("set never_ipv6", 1)[1].split(
            "set special_ipv4", 1
        )[0]
        self.assertIn("64:ff9b::/96", never_ipv6_definition)
        self.assertIn("64:ff9b:1::/48", never_ipv6_definition)
        self.assertLess(
            entrypoint.index("ip6 daddr @never_ipv6 reject"),
            entrypoint.index("ip6 daddr . tcp dport @allowed_ipv6_tcp accept"),
        )
        self.assertIn("^mode=(deny|allowlist|public)$", healthcheck)
        self.assertIn("th dport 53 reject with icmpx", entrypoint)
        self.assertIn("--reuid=10021", entrypoint)
        self.assertIn("--reuid=10022", entrypoint)
        self.assertIn("--bounding-set=-all", entrypoint)
        self.assertIn("DNS_PROXY_UID 10021U", dns_proxy)
        self.assertIn("question.qtype != 1U && question.qtype != 28U", dns_proxy)
        self.assertIn("two-byte immutable-name index", dns_proxy)
        self.assertIn("SO_PEERCRED", dns_proxy)
        self.assertIn(
            "encode_question(&question, response, response_length,",
            dns_proxy,
        )
        self.assertLess(
            dns_proxy.index(
                "encode_question(&question, response, response_length,"
            ),
            dns_proxy.index(
                "memcpy(response, request, 2U); /* restore only the workload's local ID */"
            ),
        )
        self.assertIn("DNS_FORWARDER_UID 10022U", dns_forwarder)
        self.assertIn("received == 2", dns_forwarder)
        self.assertIn("peer.uid != DNS_PROXY_UID", dns_forwarder)
        self.assertIn("PR_SET_DUMPABLE", dns_proxy)
        self.assertIn("-fstack-protector-strong", dockerfile)
        self.assertIn("-static-pie", dockerfile)
        self.assertEqual(
            dockerfile.count(
                "FROM alpine:3.22.5@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce"
            ),
            2,
        )
        self.assertNotIn("alpine:3.22.2", dockerfile)
        self.assertIn("-u 10021 -G backupsheep-dns", dockerfile)
        self.assertIn("-u 10022 -G backupsheep-dns-upstream", dockerfile)
        self.assertIn(
            "deploy/egress/workload-healthcheck.py", application_dockerfile
        )
        self.assertIn('required_endpoint("DB_HOST", "DB_PORT")', workload_healthcheck)
        self.assertIn(
            'required_endpoint("RABBITMQ_HOST", "RABBITMQ_PORT")',
            workload_healthcheck,
        )
        self.assertIn("socket.create_connection", workload_healthcheck)
        self.assertIn("validate_dns_witness", healthcheck)
        self.assertIn("resolver-state 10021", healthcheck)
        self.assertIn("forwarder-state 10022", healthcheck)
        self.assertIn("'0000000000000000'", healthcheck)

        role_guards = {
            "APP": "app-egress-guard",
            "CLOUD": "cloud-egress-guard",
            "DATABASE": "database-egress-guard",
            "FILES": "files-egress-guard",
            "STORAGE": "storage-egress-guard",
            "LOGS": "logs-egress-guard",
        }
        for role, guard in role_guards.items():
            with self.subTest(guard=guard):
                guard_block = self.service_block(guard)
                self.assertIn("<<: *egress-internal-peer-environment", guard_block)
                self.assertIn(
                    f'BACKUPSHEEP_EGRESS_ALLOW_IPV4_TCP_ENDPOINTS: "${{BACKUPSHEEP_{role}_EGRESS_ALLOW_IPV4_TCP_ENDPOINTS:-}}"',
                    guard_block,
                )
                self.assertIn(
                    f'BACKUPSHEEP_EGRESS_ALLOW_IPV6_TCP_ENDPOINTS: "${{BACKUPSHEEP_{role}_EGRESS_ALLOW_IPV6_TCP_ENDPOINTS:-}}"',
                    guard_block,
                )
                self.assertIn(
                    f'BACKUPSHEEP_EGRESS_ALLOW_DNS_NAMES: "${{BACKUPSHEEP_{role}_EGRESS_ALLOW_DNS_NAMES:-}}"',
                    guard_block,
                )

        guard_runtime = self.compose.split(
            "x-egress-guard-runtime: &egress-guard-runtime\n", 1
        )[1].split("\nx-egress-workload-healthcheck:", 1)[0]
        self.assertIn('restart: "no"', guard_runtime)
        self.assertNotIn("restart: unless-stopped", guard_runtime)
        workload_pairs = {
            "app": "app-egress-guard",
            "worker-cloud": "cloud-egress-guard",
            "worker-database": "database-egress-guard",
            "worker-files": "files-egress-guard",
            "worker-storage": "storage-egress-guard",
            "worker-logs": "logs-egress-guard",
        }
        for service, guard in workload_pairs.items():
            with self.subTest(service=service):
                service_block = self.service_block(service)
                self.assertIn(f"network_mode: service:{guard}", service_block)
                self.assertIn(
                    "healthcheck: *egress-workload-healthcheck", service_block
                )
                self.assertNotIn("pid: service:", service_block)

        peer_environment = self.compose.split(
            "x-egress-internal-peer-environment: &egress-internal-peer-environment\n",
            1,
        )[1].split("\nservices:\n", 1)[0]
        self.assertIn(
            'BACKUPSHEEP_EGRESS_DATABASE_HOST: "${DB_HOST:-db}"', peer_environment
        )
        self.assertIn(
            'BACKUPSHEEP_EGRESS_DATABASE_PORT: "${DB_PORT:-5432}"',
            peer_environment,
        )
        self.assertIn(
            'BACKUPSHEEP_EGRESS_BROKER_HOST: "${RABBITMQ_HOST:-rabbitmq}"',
            peer_environment,
        )
        self.assertIn(
            'BACKUPSHEEP_EGRESS_BROKER_PORT: "${RABBITMQ_PORT:-5672}"',
            peer_environment,
        )
        self.assertIn('BACKUPSHEEP_EGRESS_DNS_REFRESH_SECONDS: "1"', peer_environment)
        self.assertIn(
            'BACKUPSHEEP_EGRESS_POLICY_GENERATION: "${BACKUPSHEEP_EGRESS_POLICY_GENERATION:?BACKUPSHEEP_EGRESS_POLICY_GENERATION is required}"',
            peer_environment,
        )

        sample_environment = (ROOT / ".env_sample").read_text(encoding="utf-8")
        self.assertIn("BACKUPSHEEP_EGRESS_POLICY_GENERATION='2'", sample_environment)
        for role in role_guards:
            self.assertIn(
                f"BACKUPSHEEP_{role}_EGRESS_MODE='deny'",
                sample_environment,
            )
            self.assertIn(
                f"BACKUPSHEEP_{role}_EGRESS_ALLOW_IPV4_TCP_ENDPOINTS=''",
                sample_environment,
            )
            self.assertIn(
                f"BACKUPSHEEP_{role}_EGRESS_ALLOW_IPV6_TCP_ENDPOINTS=''",
                sample_environment,
            )
            self.assertIn(
                f"BACKUPSHEEP_{role}_EGRESS_ALLOW_DNS_NAMES=''",
                sample_environment,
            )

    def test_backup_storage_is_private_to_the_storage_worker(self):
        provisioner = self.service_block("staging-provision")
        self.assertIn("network_mode: none", provisioner)
        self.assertIn("- FSETID", provisioner)
        self.assertNotIn("NET_ADMIN", provisioner)
        self.assertNotIn("SYS_ADMIN", provisioner)

        for service in (
            "app",
            "worker-cloud",
            "worker-database",
            "worker-files",
            "worker-logs",
            "beat",
        ):
            with self.subTest(service=service):
                self.assertNotRegex(
                    self.service_block(service),
                    r"(?m)^\s+(?:target: /backups|- [^\n]*:/backups(?:\s|$))",
                )

        storage_worker = self.service_block("worker-storage")
        self.assertIn("source: backup_storage", storage_worker)
        self.assertIn("target: /backups", storage_worker)
        self.assertIn(
            "source: backup_storage\n        target: /volumes/backup-storage",
            self.service_block("staging-provision"),
        )

    def test_all_local_storage_mutations_route_to_storage_worker(self):
        for task in (
            "validate_local_storage",
            "validate_pending_local_storages",
            "delete_backup_requested",
            "delete_storage_requested",
            "resume_requested_storage_deletions",
            "delete_local_node_requested",
            "resume_requested_local_node_deletions",
        ):
            with self.subTest(task=task):
                self.assertEqual(self.task_queues[task], "storage")

        self.assertEqual(self.task_queues["node_delete_requested"], "default")
        self.assertEqual(
            self.task_queues["resume_requested_node_deletions"], "default"
        )
        self.assertEqual(self.task_queues["delete_cloud_node_requested"], "cloud")
        for retired_task in (
            "clean_delete_failed_backups",
            "delete_requested_integrations",
            "delete_requested_storages",
            "account_delete",
        ):
            with self.subTest(retired_task=retired_task):
                self.assertNotIn(retired_task, self.task_queues)

    def test_web_and_notification_roles_cannot_modify_staged_artifacts(self):
        app = self.service_block("app")
        self.assertNotIn("source: backup_workdir", app)
        self.assertNotIn("- backup_workdir:/code/_storage", app)
        self.assertNotIn("ssh_trust:/var/lib/backupsheep/ssh-trust", app)
        self.assertNotIn("/code/_storage", self.service_block("worker-logs"))
        self.assertEqual(self.task_queues["delete_old_logs"], "files")
        self.assertEqual(self.task_queues["delete_old_database_logs"], "database")
        self.assertEqual(self.task_queues["delete_old_storage_logs"], "storage")
        self.assertEqual(self.task_queues["reset_incremental_cache"], "files")

    def test_tenant_trust_is_ephemeral_and_managed_identities_are_lane_split(self):
        app = self.service_block("app")
        database = self.service_block("worker-database")
        files = self.service_block("worker-files")
        secret_environment = self.compose.split(
            "x-app-secret-environment: &app-secret-environment\n", 1
        )[1].split("\nx-app-secrets:", 1)[0]
        self.assertNotIn("SSH_KNOWN_HOSTS_PATH", secret_environment)
        self.assertIn(
            'SSH_MANAGED_PRIVATE_KEY_PATH: ""',
            self.compose,
        )
        self.assertIn("SSH_MANAGED_DATABASE_PUBLIC_KEY", self.compose)
        self.assertIn("SSH_MANAGED_FILES_PUBLIC_KEY", self.compose)
        self.assertIn('SSH_MANAGED_LANE_ISOLATION_REQUIRED: "true"', self.compose)
        for block in (app, database, files):
            self.assertNotIn("ssh_trust:/var/lib/backupsheep/ssh-trust", block)
        self.assertIn("- ssh_managed_database_private_key", database)
        self.assertNotIn("- ssh_managed_files_private_key", database)
        self.assertIn("- ssh_managed_files_private_key", files)
        self.assertNotIn("- ssh_managed_database_private_key", files)
        self.assertNotIn("- ssh_managed_database_private_key", app)
        self.assertNotIn("- ssh_managed_files_private_key", app)
        retired_volume = self.compose.split("\nvolumes:\n", 1)[1].split(
            "\nsecrets:\n", 1
        )[0]
        self.assertNotRegex(retired_volume, r"(?m)^\s*ssh_trust:")

    def test_existing_volume_non_root_migration_is_operator_gated(self):
        guide = (ROOT / "docs" / "guides" / "upgrades.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("One-time non-root volume migration", guide)
        self.assertIn("--migrate-staging-layout", guide)
        self.assertIn("migrate-empty-legacy-v3", guide)
        self.assertIn("networkless\nroot one-shot", guide)
        self.assertIn("10004:10004", guide)
        self.assertNotIn("--user 0:0", guide)
        self.assertNotIn("chown -R 10001:10001 /code/_storage /backups", guide)

    def test_disaster_recovery_runbook_uses_fail_closed_database_commands(self):
        guide = (ROOT / "docs" / "guides" / "disaster-recovery.md").read_text(
            encoding="utf-8"
        )
        backup = guide.split(
            "### 1. Stage, validate and atomically publish one recovery set", 1
        )[1].split(
            "### 2. Protect Local Storage", 1
        )[0]
        restore = guide.split(
            "### 3. Provision lane roles, then restore PostgreSQL", 1
        )[1].split("### 4. Start the application", 1)[0]

        for command in (backup, restore):
            with self.subTest(command=command[:40]):
                self.assertIn("/run/secrets/db_bootstrap_password", command)
                self.assertIn("PGPASSWORD=", command)
                self.assertIn("--host=127.0.0.1", command)
                self.assertIn("--no-password", command)
                self.assertIn("--no-owner", command)
                self.assertIn("--no-acl", command)
                self.assertIn("--no-security-labels", command)

        self.assertIn('RECOVERY_STAGING="${RECOVERY_PARENT}/.${RECOVERY_NAME}.staging"', backup)
        self.assertIn('RECOVERY_LOCK="${RECOVERY_PARENT}/.${RECOVERY_NAME}.publish-lock"', backup)
        self.assertIn('[[ ! -e "${RECOVERY_SET}" && ! -L "${RECOVERY_SET}" ]]', backup)
        self.assertIn(
            '[[ ! -e "${RECOVERY_STAGING}" && ! -L "${RECOVERY_STAGING}" ]]',
            backup,
        )
        self.assertIn('mkdir -m 700 -- "${RECOVERY_STAGING}"', backup)
        self.assertIn("--no-clobber --no-target-directory", backup)
        publish = backup.index("mv --no-clobber --no-target-directory")
        self.assertLess(backup.rindex("pg_restore --list"), publish)
        self.assertIn('"${RECOVERY_STAGING}" "${RECOVERY_SET}"', backup[publish:])
        self.assertIn('file_identity "${RECOVERY_SET}"', backup)
        self.assertIn('== "${STAGING_IDENTITY}"', backup)
        self.assertNotIn("mktemp", backup)
        self.assertNotIn("rm -", backup)
        self.assertIn("--exit-on-error", restore)
        self.assertIn("--single-transaction", restore)
        self.assertLess(restore.index("db-provision"), restore.index("pg_restore"))
        self.assertIn("'exited|0'", restore)

    def test_disaster_recovery_copy_and_mount_inventory_are_bounded(self):
        guide = (ROOT / "docs" / "guides" / "disaster-recovery.md").read_text(
            encoding="utf-8"
        )
        copy = guide.split(
            "### 1. Stage, validate and atomically publish one recovery set", 1
        )[1].split(
            "### 2. Protect Local Storage", 1
        )[0]
        mounts = guide.split("### 2. Protect Local Storage", 1)[1].split(
            "## Restore to a replacement host", 1
        )[0]

        self.assertIn("set -euo pipefail", copy)
        self.assertIn('[[ ! -f "$1" || -L "$1" ]]', copy)
        self.assertIn("stat -c '%h'", copy)
        self.assertIn("stat -f '%l'", copy)
        self.assertIn("hidden_sources=(", copy)
        self.assertIn("Refusing unreviewed hidden deployment-secret entries", copy)
        self.assertIn("require_regular_file \"${source}\"", copy)
        self.assertIn("artifact_local_file_database_keyring", copy)
        self.assertIn("artifact_local_file_files_keyring", copy)
        self.assertIn("secret_sources_after=(.secrets/*)", copy)
        self.assertIn("copied_secrets=(", copy)
        self.assertIn("cmp -s --", copy)
        self.assertIn("git rev-parse --verify 'HEAD^{commit}'", copy)
        self.assertIn('staged_entries=("${RECOVERY_STAGING}"/*)', copy)

        self.assertIn("ps --all --quiet", mounts)
        self.assertIn("while IFS= read -r container", mounts)
        self.assertIn(".Source", mounts)
        self.assertIn(".RW", mounts)
        self.assertIn("docker volume inspect", mounts)
        self.assertNotIn('container="$(bs_compose', mounts)
        self.assertLess(
            mounts.index("Stop `app` and Beat together"),
            mounts.index("first Celery drain inspection"),
        )
        self.assertLess(
            mounts.index("first Celery drain inspection"),
            mounts.index("Stop all five exact workers"),
        )
        self.assertLess(
            mounts.index("Stop all five exact workers"),
            mounts.index("Inside that stable cut"),
        )
        self.assertIn("rabbitmqctl -q -p backupsheep list_queues", mounts)
        self.assertIn("exactly one numeric row for each", mounts)
        self.assertIn("zero consumers and zero\n   unacknowledged messages", mounts)
        self.assertIn("secret-safe, read-only PostgreSQL/report", mounts)
        self.assertIn("without opening a broker publisher or consumer", mounts)

    def test_upgrade_stable_cut_closes_ingress_before_drain_and_rechecks_state(self):
        guide = (ROOT / "docs" / "guides" / "upgrades.md").read_text(
            encoding="utf-8"
        )
        before_change = guide.split("## Before the change", 1)[1].split(
            "## One-time legacy SSH trust", 1
        )[0]

        intake_stop = before_change.index(
            "bs_compose --profile operations stop app beat"
        )
        intake_quiesced = before_change.index(
            'test -z "${RUNNING_INTAKE_SERVICES}"', intake_stop
        )
        first_inspection = before_change.index("celery -A backupsheep inspect active")
        reserved_inspection = before_change.index(
            "celery -A backupsheep inspect reserved"
        )
        scheduled_inspection = before_change.index(
            "celery -A backupsheep inspect scheduled"
        )
        worker_stop = before_change.index(
            "worker-cloud worker-database worker-files worker-storage worker-logs",
            first_inspection,
        )
        no_running = before_change.index(
            'test -z "${RUNNING_APPLICATION_SERVICES}"', worker_stop
        )
        durable_recheck = before_change.index(
            "stable-cut durable-row recheck", worker_stop
        )
        broker_recheck = before_change.index(
            "rabbitmqctl -q -p backupsheep list_queues", durable_recheck
        )
        recovery_publish = before_change.index(
            "stage, validate and atomically publish", broker_recheck
        )

        drain_reconciled = before_change.index(
            "terminal or explicitly reconciled", first_inspection
        )

        self.assertLess(intake_stop, intake_quiesced)
        self.assertLess(intake_quiesced, first_inspection)
        self.assertLess(first_inspection, reserved_inspection)
        self.assertLess(reserved_inspection, scheduled_inspection)
        self.assertLess(scheduled_inspection, drain_reconciled)
        self.assertLess(drain_reconciled, worker_stop)
        self.assertLess(scheduled_inspection, worker_stop)
        self.assertLess(first_inspection, worker_stop)
        self.assertLess(worker_stop, no_running)
        self.assertLess(no_running, durable_recheck)
        self.assertLess(durable_recheck, broker_recheck)
        self.assertLess(broker_recheck, recovery_publish)
        self.assertIn('grep -E \'^(app|beat)$\'', before_change)
        self.assertGreaterEqual(
            before_change.count(
                "RUNNING_SERVICES=\"$(\n"
                "     bs_compose --profile operations ps --status running --services\n"
                "   )\" || exit 1"
            ),
            2,
        )
        self.assertNotIn(
            "ps --status running --services\n   } | grep", before_change
        )
        self.assertIn("name messages_ready messages_unacknowledged consumers", before_change)
        self.assertIn("failed || count != 6", before_change)
        self.assertIn("consumers != 0 || unacked != 0", before_change)
        self.assertIn("--silent", before_change)
        self.assertIn("secret-safe, read-only\n   PostgreSQL/report command", before_change)
        self.assertIn("without opening a broker\n   publisher or consumer", before_change)
        self.assertNotIn("rabbitmqctl -q list_queues", before_change)

    def test_operational_queue_diagnostics_target_the_application_vhost(self):
        for relative_path in (
            "docs/guides/operations.md",
            "docs/guides/observability.md",
        ):
            with self.subTest(relative_path=relative_path):
                guide = (ROOT / relative_path).read_text(encoding="utf-8")
                self.assertIn(
                    "rabbitmqctl -q -p backupsheep list_queues", guide
                )
                self.assertIn(
                    "name messages_ready messages_unacknowledged consumers durable --silent",
                    guide,
                )
                self.assertNotIn(
                    "rabbitmqctl list_queues name messages_ready", guide
                )

        operations = (ROOT / "docs" / "guides" / "operations.md").read_text(
            encoding="utf-8"
        )
        planned = operations.split("## Planned maintenance", 1)[1].split(
            "## What survives a crash", 1
        )[0]
        self.assertIn("upgrade stable-cut sequence", planned)
        self.assertIn("quiescing the app\nwith Beat before the first drain", planned)
        self.assertNotIn("application change", planned)

    def test_observability_inventory_resolves_scaled_mount_sources(self):
        guide = (ROOT / "docs" / "guides" / "observability.md").read_text(
            encoding="utf-8"
        )
        capacity = guide.split("## Capacity monitoring", 1)[1].split(
            "## Suggested alert thresholds", 1
        )[0]

        self.assertIn("`postgres_data_v1`", capacity)
        self.assertNotIn("`pgdata`", capacity)
        self.assertIn("BACKUPSHEEP_COMPOSE_PROJECT_NAME", capacity)
        self.assertIn("ps --all --quiet", capacity)
        self.assertIn("while IFS= read -r container", capacity)
        self.assertIn("com.docker.compose.project", capacity)
        self.assertIn(".Source", capacity)
        self.assertIn(".Destination", capacity)
        self.assertIn(".RW", capacity)
        self.assertIn("docker volume inspect", capacity)
        self.assertIn(".Mountpoint", capacity)
        self.assertNotIn('container="$(./backupsheep-compose', capacity)

    def test_artifact_rotation_runbook_uses_guarded_container_oneoffs(self):
        guide = (ROOT / "docs" / "guides" / "installation.md").read_text(
            encoding="utf-8"
        )
        rotation = guide.split("### Artifact keyring custody and rotation", 1)[1].split(
            "For non-Docker installations", 1
        )[0]

        self.assertNotIn("python scripts/manage_artifact_keyring.py inspect", rotation)
        self.assertIn("LocalFileKeyProvider", rotation)
        self.assertIn('GUARD="${LANE}-egress-guard"', rotation)
        self.assertGreaterEqual(
            rotation.count(
                "up --detach --no-build --no-deps \\\n"
                '  --force-recreate "${GUARD}" "${WORKER}"'
            ),
            2,
        )
        self.assertGreaterEqual(rotation.count('stop "${WORKER}"'), 2)
        run_options = re.findall(
            r"backupsheep-compose --profile operations run (?P<options>[^\n]+)",
            rotation,
        )
        self.assertEqual(len(run_options), 3)
        for options in run_options:
            with self.subTest(options=options):
                self.assertIn('--rm --no-deps "${WORKER}"', options)
        self.assertIn('"${INSTALLER[@]}" "${INSTALL_ARGS[@]}"', rotation)
        self.assertIn('--rotate-artifact-keyring "${LANE}"', rotation)

    def test_production_capacity_names_the_active_postgres_volume(self):
        guide = (ROOT / "docs" / "guides" / "production.md").read_text(
            encoding="utf-8"
        )
        capacity = guide.split("## Persistent data and capacity", 1)[1]
        self.assertIn("| `postgres_data_v1` |", capacity)
        self.assertNotRegex(capacity, r"(?m)^\| `pgdata` \|")

    def test_hardened_upgrade_uses_atomic_exact_ref_installer_then_explicit_operations(self):
        guide = (ROOT / "docs" / "guides" / "upgrades.md").read_text(
            encoding="utf-8"
        )
        hardened = guide.split(
            "For an installation already at staging layout v3", 1
        )[1].split("## Configuration changes between versions", 1)[0]

        self.assertIn("atomically binds all six local image references", hardened)
        self.assertIn('--local-build\n  --ref "${TARGET_COMMIT}"', hardened)
        self.assertIn('--project-name "${CURRENT_PROJECT}"', hardened)
        self.assertIn(
            'INSTALLER=("$PWD/install.sh" --allow-root-install)', hardened
        )
        self.assertIn(
            'INSTALL_ARGS+=(--approved-compose-file "$PWD/docker-compose.override.yml")',
            hardened,
        )
        self.assertIn("Deliberately omit --enable-operations", hardened)
        self.assertIn('"${INSTALLER[@]}" "${INSTALL_ARGS[@]}"', hardened)
        self.assertNotIn('./install.sh "${INSTALL_ARGS[@]}"', guide)
        self.assertNotIn("ENV_TEMPORARY=", hardened)
        self.assertNotIn("bs_compose run --rm migrate", hardened)
        self.assertIn("## Verify the core deployment", hardened)
        self.assertIn("## Resume provider operations explicitly", hardened)
        self.assertIn(
            "cloud-egress-guard database-egress-guard files-egress-guard",
            hardened,
        )
        self.assertIn("There is\nno operations-only installer mode", hardened)

    def test_unsupported_one_click_paas_templates_are_not_shipped_or_advertised(self):
        retired_paths = (
            "app.json",
            "heroku.yml",
            "render.yaml",
            "startup.sh",
            "deploy/railway/web.railway.json",
            "deploy/railway/worker.railway.json",
            "deploy/railway/beat.railway.json",
        )
        for relative in retired_paths:
            with self.subTest(path=relative):
                self.assertFalse((ROOT / relative).exists())

        for relative in ("docs/render.md", "docs/heroku.md", "docs/railway.md"):
            with self.subTest(tombstone=relative):
                tombstone = (ROOT / relative).read_text(encoding="utf-8")
                self.assertIn("does not support or ship", tombstone)
                self.assertIn("split-role manual process contract", tombstone)

        advertised_surfaces = "\n".join(
            (ROOT / relative).read_text(encoding="utf-8")
            for relative in (
                "README.md",
                "docs/README.md",
                ".github/workflows/supply-chain-security.yml",
            )
        )
        for retired_reference in (
            "render.com/deploy",
            "heroku.com/deploy",
            "docs/render.md",
            "docs/heroku.md",
            "docs/railway.md",
            "deploy/railway/",
        ):
            with self.subTest(reference=retired_reference):
                self.assertNotIn(retired_reference, advertised_surfaces)

    def test_onboarding_token_is_not_printed_by_installer(self):
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("printf 'Onboarding token:", installer)
        self.assertIn("cat .secrets/onboarding_token", installer)
        self.assertIn('set_env_value ONBOARDING_INSTALL_TOKEN ""', installer)

    def test_installer_refuses_automatic_existing_broker_migration(self):
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        guide = (ROOT / "docs" / "guides" / "rabbitmq-upgrade.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("ENV_WAS_PRESENT", installer)
        self.assertIn("--migrate-rabbitmq-identities", installer)
        self.assertIn("still shares one RabbitMQ credential", installer)
        self.assertIn("refuses to open an existing volume", guide)

    def test_build_metadata_is_not_in_public_static_root(self):
        public_root = ROOT / "apps" / "console" / "_static" / "console"
        for filename in ("package.json", "package-lock.json", "tailwind.config.js"):
            with self.subTest(filename=filename):
                self.assertFalse((public_root / filename).exists())
        self.assertTrue((ROOT / "tailwind.config.js").is_file())

    def test_sample_documents_bounded_api_token_lifetime(self):
        env_sample = (ROOT / ".env_sample").read_text(encoding="utf-8")
        environment_reference = (
            ROOT / "docs" / "reference" / "environment-variables.md"
        ).read_text(encoding="utf-8")

        self.assertIn("API_TOKEN_TTL_SECONDS=2592000", env_sample)
        self.assertIn("`API_TOKEN_TTL_SECONDS`", environment_reference)
        self.assertIn("30 days", environment_reference)
        self.assertIn("90-day", environment_reference)

    def test_remote_build_installers_are_integrity_checked(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(
            "0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76",
            dockerfile,
        )
        self.assertIn("B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8", dockerfile)
        self.assertIn(
            "a4bcd9f16a53cc763f87b9955dbcdced33c7aa90296b157eb6ceef0f156f4327",
            dockerfile,
        )
        self.assertIn("BCA43417C3B485DD128EC6D4B7B3B788A8D3785C", dockerfile)
        self.assertIn("gpg --batch --verify", dockerfile)
        self.assertNotIn("mariadb_repo_setup | bash", dockerfile)
        self.assertNotIn("oh-my-zsh", dockerfile)
