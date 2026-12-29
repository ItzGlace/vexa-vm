# Resource alerts

Open **Settings → Alerts** (`/settings#alerts`). Enable the rules you need, set each threshold
to a whole percentage from 1 through 100, then review and save the changes. All rules start
disabled on fresh installations and upgrades. The policy applies across the node. Saving it
requires no restart and records the old and new thresholds in the audit log.

| Rule | Measurement |
| --- | --- |
| Host CPU | CPU usage across the node |
| Host memory | Used physical memory divided by total physical memory |
| Host storage | Space used on the root filesystem, or the largest sampled filesystem if root is unavailable |
| VM CPU | Per-guest CPU time normalized by allocated vCPUs, for running guests |
| VM traffic | Combined incoming and outgoing bytes divided by the current finite quota |

The evaluator checks the most recent samples about every 15 seconds. Short spikes between
checks can be missed. A reading at or above the threshold opens one alert per resource and
metric. Later readings update it in place. A reading below the threshold closes it. A changed
or disabled rule, a removed VM, a stopped CPU monitor or a removed quota can also close an
alert. Repeated high readings do not generate duplicate notifications.

An absent sample never signals recovery. The panel marks active measurements stale after
three configured sample intervals or 60 seconds, whichever is longer. Traffic rules read the
current persisted usage and quota directly, including resets and limit changes. Zero and
null limits are unlimited and excluded. Alert evaluation never writes to quotas, usage counters
or VM configuration.

**Overview** refreshes the active count and up to four active alerts every 30 seconds while
the browser tab is visible. **Settings → Alerts** shows up to 50 records, active first, followed
by the latest closed alerts. Use **Refresh** there for current values. Closed alerts expire
after 30 days. Their VM name and ID remain in local history until expiry, including after
VM deletion.

## API and permissions

Both methods require an authenticated administrator or super administrator browser session
with `settings:read`, `host:read` and `vms:read`. API keys and customer sessions cannot access
this endpoint. Changes also require `settings:write` and the session's `X-CSRF-Token` header.

- `GET /api/v1/alerts` returns `policy`, `can_write`, `notifications`, `active_count` and `alerts`.
- `PUT /api/v1/alerts` replaces the entire policy using its current revision. Provide all five
  thresholds explicitly. Use JSON null to turn a rule off. A stale revision returns HTTP 409.
  Reload, review the latest policy and submit again. The response includes the updated policy.
  Alert history reflects the change after the next evaluation.

An example request for a node at revision zero follows.

```json
{
  "revision": 0,
  "host_cpu": null,
  "host_memory": 90,
  "host_storage": 85,
  "vm_cpu": null,
  "vm_traffic": 90
}
```

## Optional signed HTTPS delivery

The panel works without an external receiver. To send alerts to an integration you operate,
add both variables to the web service's protected environment file. Use an endpoint you
control and a dedicated random secret, for example the output of `openssl rand -hex 32`.
Restrict read access to the service operator. Never put credentials in the URL, configuration
screens, source control or logs.

| Variable | Requirement |
| --- | --- |
| `VEXA_ALERT_WEBHOOK` | Fixed public HTTPS URL on port 443 without credentials or query parameters |
| `VEXA_ALERT_SECRET` | Shared signing key of 32–256 bytes, used as literal UTF-8 bytes |

Restart the panel service with `sudo systemctl restart vexa-vm` after changing the service
environment. Mock mode suppresses delivery. Web requests cannot select a destination. Every
delivery validates all resolved addresses against the same public-address policy as image
downloads, pins the addresses for the HTTPS connection, and disables redirects and proxies.
The panel reports whether the integration is configured, disabled or invalid. A configured
destination still needs working DNS, a valid TLS certificate and a reachable receiver.

Each evaluation with changes sends one JSON POST containing `sent_at` (UTC Unix seconds)
and an `events` array. Each event includes `id`, `metric`, `vm_id` (null for the host),
`threshold`, `value`, `sampled_at` and `reason`. An opening event has a null reason. Closing
events use `recovered`, `disabled`, `changed`, `removed`, `stopped` or `unlimited`. The two
transitions share the same alert ID. VM names and guest credentials stay out of the payload.

Verify `X-Vexa-Signature` against `sha256=` followed by the lowercase hexadecimal HMAC-SHA256
of the **exact request body bytes**, using a constant-time comparison. Reject stale timestamps
and deduplicate each transition by sender, ID and reason. Use a distinct secret for each
node. Return HTTP 2xx promptly. Delivery is best effort, with no automatic retries or replay
after a restart. If a request fails, check `journalctl -u vexa-vm` for the delivery warning
and use local history to reconcile missing events.
