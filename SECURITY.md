# Security Policy · 보안 정책

## Supported versions · 지원 버전

Security fixes are released for the latest minor line only. Install a tagged release and upgrade by re-running the
installer with the new tag.

보안 수정은 최신 마이너 버전에만 제공됩니다. 태그된 릴리스를 설치하고, 새 태그로 설치 스크립트를 다시 실행해 업그레이드하세요.

| Version | Supported |
| --- | --- |
| 1.4.x | Yes |
| < 1.4 | No |

## Reporting a vulnerability · 취약점 제보

Do **not** open a public issue for a vulnerability. Use GitHub **Security → Report a vulnerability** (private
vulnerability reporting) on this repository. Include the affected version, a reproduction and the impact. Reports are
handled on a best-effort basis; confirmed issues are fixed in the latest release line and noted in `CHANGELOG.md`.

취약점은 공개 이슈로 올리지 말고 이 저장소의 **Security → Report a vulnerability**(비공개 제보)를 사용해 주세요.

## Deployment model · 배포 모델

This API is **self-hosted**: every customer deploys it into their own hub project and issues their own keys. There is
no shared, vendor-operated endpoint and no vendor-issued key. Nothing in this repository points at a specific
deployment; a guard test (`tests/unit/test_no_hardcoded_environment.py`) keeps it that way.

이 API는 **고객사 자체 호스팅**입니다. 고객사가 자기 허브 프로젝트에 배포하고 자기 키를 직접 발급합니다. 공용 엔드포인트나
공급자가 발급하는 키는 없습니다.

## Key handling · 키 관리

- **Bootstrap admin key**: created by the installer directly in Secret Manager (`<service>-bootstrap-key`) and never
  printed. Use it only to issue scoped keys. Read access = `roles/secretmanager.secretAccessor` on that secret; grant
  it to as few people as possible.
- **One key per consumer** (console, portal, agent, CI) with the minimum scopes, issued with
  `scripts/issue_api_key.sh`. Prefer `--store-secret PROJECT/SECRET` so the key is never shown, and `--expires` for
  temporary access.
- **Never** put a key in source code, a prompt, an agent instruction, a chat or a ticket. An agent that holds an
  `admin` or `caps:write` key can block users and change caps in every managed project of that deployment.
- **Revoke** a leaked or unused key immediately: `scripts/issue_api_key.sh --project HUB --revoke KEY_ID`.
  Revocation takes effect on the next request.

### Rotating the bootstrap admin key · 부트스트랩 키 교체

```bash
HUB=your-hub-project; REGION=your-region; SERVICE=gcp-ai-usage-caps-api
NEW="gcpai_$(python3 -c 'import secrets; print(secrets.token_hex(6) + "_" + secrets.token_urlsafe(32))')"
printf '%s' "$NEW" | gcloud secrets versions add "${SERVICE}-bootstrap-key" --data-file=- --project="$HUB"; unset NEW
# The service reads the secret at start-up: roll a new revision so the new version is loaded.
gcloud run services update "$SERVICE" --project="$HUB" --region="$REGION" --update-labels="key-rotated=$(date +%Y%m%d%H%M)"
# After verifying the new key works, disable the old version (N = previous version number).
gcloud secrets versions disable N --secret="${SERVICE}-bootstrap-key" --project="$HUB"
```

Keys issued with the old bootstrap key keep working; they are independent records.

## Hardening checklist for operators · 운영자 점검표

- Install a pinned release: `CAPS_API_REF=vX.Y.Z bash <(curl -fsSL .../scripts/install.sh) ...`
- Run `GET /v1/admin/readiness` after install; blocking needs the organization roles (`--grant-org-roles`).
- Restrict ingress when every caller is inside your network: `gcloud run services update SERVICE --ingress internal`
  (or `internal-and-cloud-load-balancing` behind a load balancer). The installer follows the organization policy
  `run.allowedIngress` automatically.
- Keep Data Access audit logs and inference request logging on for every managed project, or usage is under-counted.
- Review `GET /v1/audit-logs` and `GET /v1/admin/api-keys` regularly; remove keys with no recent `last_used_at`.
- `503` on `/v1/internal/usage-event` is deliberate back-pressure (Pub/Sub redelivers); exclude that path from 5xx
  alerts and alert on every other 5xx.
- Subscribe a webhook to `readiness.degraded` so a broken log pipeline does not go unnoticed.
