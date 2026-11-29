//! Resolution pipeline: resolve each source (asn -> RIPEstat, literal -> verbatim, geoip ->
//! RIPEstat, dns -> A record) into (net, label) pairs, dedupe/collapse per label, then punch out
//! every excluded network (resolved the same way).
//!
//! No node's endpoint is excluded on its own: a per-node config holds no list of the others, so
//! `bypass.exclude` has to name every public endpoint that could fall inside `bypass.include`.

use anyhow::{Context, Result};
use sliplib_config::router::BypassSourceEntry;
use sliplib_net::{IpNet, Ipv4Net};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Per-call ceiling for one RIPEstat request. `reqwest`'s default is *no* request timeout at all
/// unless configured, hence `RIPESTAT_CLIENT` below.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(15);

/// Ceiling on one whole `resolve()` call, not just its individual requests: a caller may hold a
/// lock across the whole call.
pub const RESOLVE_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);

/// One shared client for every RIPEstat call - connection/TLS reuse across the lookups a single
/// resolve makes, instead of a fresh connection pool and TLS handshake per request.
///
/// Fallible rather than `.expect()`-built: building the TLS backend can fail on its own, and an
/// `.expect()` here panics the whole process when the extension's rootfs gives
/// `rustls-platform-verifier` nowhere to find a CA store; see
/// `../../extension-services/router.yaml`'s `mounts:`, which bind-mounts the Talos host's own
/// `/etc/ssl/certs` into the container to fix that at the packaging level rather than here), and a
/// `LazyLock` initializer panicking on first access would take down this whole process rather than
/// just this bypass resolution attempt - exactly what `current_bypass_routes`'s retry/
/// last-known-good-cache handling above exists to avoid.
static RIPESTAT_CLIENT: LazyLock<reqwest::Result<reqwest::Client>> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(NETWORK_TIMEOUT)
        .user_agent("talos-extensions-router")
        .build()
});

/// RIPEstat's documented limit is 8 concurrent requests per IP
/// (https://stat.ripe.net/docs/02.data-api/); kept comfortably under that cap.
static RIPESTAT_CONCURRENCY: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(5));

/// RIPEstat's suggested self-identification query param. Required format: alphanumeric plus
/// hyphens/underscores only, no whitespace.
const RIPESTAT_SOURCEAPP: &str = "talos-extensions-router";

async fn ripestat_get(url: &str) -> Result<serde_json::Value> {
    let client = RIPESTAT_CLIENT
        .as_ref()
        .map_err(|e| anyhow::anyhow!("failed to build RIPEstat HTTP client: {e}"))?;
    let _permit = RIPESTAT_CONCURRENCY
        .acquire()
        .await
        .context("the RIPEstat request limit is closed")?;
    client
        .get(format!("{url}&sourceapp={RIPESTAT_SOURCEAPP}"))
        .send()
        .await
        .with_context(|| format!("RIPEstat request to {url} failed"))?
        .error_for_status()
        .context("RIPEstat returned an error status")?
        .json()
        .await
        .context("failed to parse RIPEstat response as JSON")
}

/// Validates RIPEstat's expected ASN format (`AS` followed by digits, e.g. `"AS15169"`) before
/// it's spliced into a request URL - a malformed value here isn't just a confusing upstream
/// error, it's unvalidated config input reaching a query string (e.g. `"AS123&foo=bar"` would
/// inject an extra query parameter into the RIPEstat request).
fn validate_asn(asn: &str) -> Result<()> {
    let digits = asn
        .strip_prefix("AS")
        .with_context(|| format!("ASN {asn:?} must start with \"AS\""))?;
    anyhow::ensure!(
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
        "ASN {asn:?} is not in the expected AS<digits> format"
    );
    Ok(())
}

/// Every IPv4 prefix `asn` (e.g. `"AS15169"`) actually announces, via RIPEstat's
/// announced-prefixes API - IPv6 entries are dropped (IPv4-only scope, see this module's own
/// doc comment).
async fn asn_prefixes(asn: &str) -> Result<Vec<String>> {
    validate_asn(asn)?;
    let url = format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}");
    let resp = ripestat_get(&url).await?;
    let prefixes = resp
        .pointer("/data/prefixes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| entry.get("prefix")?.as_str())
                .filter(|p| !p.contains(':'))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(prefixes)
}

/// Validates ISO 3166-1 alpha-2 format (exactly two ASCII letters) before it's spliced into a
/// request URL - same rationale as `validate_asn`. Returns the normalized (uppercase) code.
fn validate_country(country: &str) -> Result<String> {
    anyhow::ensure!(
        country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic()),
        "country {country:?} is not a valid ISO 3166-1 alpha-2 code"
    );
    Ok(country.to_ascii_uppercase())
}

/// Every IPv4 block RIPE NCC has allocated/assigned to `country` (ISO 3166-1 alpha-2), via
/// RIPEstat's country-resource-list API - the same registry data every GeoIP database derives
/// from.
async fn geoip_country_prefixes(country: &str) -> Result<Vec<String>> {
    let url =
        format!("https://stat.ripe.net/data/country-resource-list/data.json?resource={country}");
    let resp = ripestat_get(&url).await?;
    let prefixes = resp
        .pointer("/data/resources/ipv4")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(prefixes)
}

async fn collect_source(source: &BypassSourceEntry) -> Result<Vec<(String, String)>> {
    match source.kind.as_str() {
        "literal" => {
            let prefixes = source
                .prefixes
                .as_ref()
                .context("literal source requires `prefixes`")?;
            Ok(prefixes
                .iter()
                .map(|p| (p.net.clone(), p.label.clone().unwrap_or_default()))
                .collect())
        }
        "asn" => {
            let label = source
                .label
                .clone()
                .context("asn source requires `label`")?;
            let asns = source.asns.as_ref().context("asn source requires `asns`")?;
            let routes_per_asn =
                futures::future::try_join_all(asns.iter().map(|asn| asn_prefixes(asn))).await?;
            Ok(routes_per_asn
                .into_iter()
                .flatten()
                .map(|route| (route, label.clone()))
                .collect())
        }
        "dns" => {
            let label = source
                .label
                .clone()
                .context("dns source requires `label`")?;
            let hostnames = source
                .hostnames
                .as_ref()
                .context("dns source requires `hostnames`")?;
            let mut entries = Vec::new();
            for host in hostnames {
                let addrs = sliplib_net::dns::lookup((host.as_str(), 0))
                    .await
                    .with_context(|| format!("DNS lookup failed for {host}"))?;
                for addr in addrs {
                    if let std::net::SocketAddr::V4(v4) = addr {
                        entries.push((format!("{}/32", v4.ip()), label.clone()));
                    }
                }
            }
            Ok(entries)
        }
        "geoip" => {
            let country = source
                .country
                .clone()
                .context("geoip source requires `country`")?;
            let country = validate_country(&country)?;
            let label = source
                .label
                .clone()
                .unwrap_or_else(|| format!("geoip {country}"));
            Ok(geoip_country_prefixes(&country)
                .await?
                .into_iter()
                .map(|p| (p, label.clone()))
                .collect())
        }
        other => anyhow::bail!("unknown bypass source kind: {other:?}"),
    }
}

/// Dedupe exact-duplicate CIDRs (first label wins), group by label, collapse each label's set
/// independently - a merge never crosses label/org boundaries.
fn dedupe_and_aggregate(entries: Vec<(String, String)>) -> Vec<(Ipv4Net, String)> {
    let mut by_net: std::collections::BTreeMap<Ipv4Net, String> = std::collections::BTreeMap::new();
    for (cidr_str, label) in entries {
        let Ok(cidr) = sliplib_net::parse_ipv4(&cidr_str) else {
            tracing::warn!(cidr = cidr_str, "skipping malformed CIDR in bypass source");
            continue;
        };
        by_net.entry(cidr).or_insert(label);
    }
    let mut by_label: std::collections::BTreeMap<String, Vec<Ipv4Net>> =
        std::collections::BTreeMap::new();
    for (cidr, label) in by_net {
        by_label.entry(label).or_default().push(cidr);
    }
    let mut result = Vec::new();
    for (label, nets) in by_label {
        for net in Ipv4Net::aggregate(&nets) {
            result.push((net, label.clone()));
        }
    }
    result.sort();
    result
}

async fn resolve_entries(sources: &[BypassSourceEntry]) -> Result<Vec<(Ipv4Net, String)>> {
    let per_source = futures::future::try_join_all(sources.iter().map(collect_source)).await?;
    Ok(dedupe_and_aggregate(
        per_source.into_iter().flatten().collect(),
    ))
}

/// Full pipeline: resolve `sources` and `exclude` (identical resolution logic for both, via
/// `resolve_entries`), then punch every exclusion out of every included prefix.
///
/// Any resolution failure fails the whole call rather than returning a partial result: a partial
/// exclusion list would blackhole what it missed, so a failure fails closed, toward no blackholing.
pub async fn resolve(
    sources: &[BypassSourceEntry],
    exclude: &[BypassSourceEntry],
) -> Result<Vec<(String, String)>> {
    tokio::time::timeout(RESOLVE_TOTAL_TIMEOUT, resolve_inner(sources, exclude))
        .await
        .with_context(|| {
            format!("bypass resolution exceeded its total budget of {RESOLVE_TOTAL_TIMEOUT:?}")
        })?
}

async fn resolve_inner(
    sources: &[BypassSourceEntry],
    exclude: &[BypassSourceEntry],
) -> Result<Vec<(String, String)>> {
    let included = resolve_entries(sources).await?;
    anyhow::ensure!(
        !included.is_empty(),
        "computed zero prefixes from sources - a source likely failed to resolve, refusing to \
         return an empty bypass"
    );

    let exclude_nets: Vec<Ipv4Net> = resolve_entries(exclude)
        .await?
        .into_iter()
        .map(|(net, _label)| net)
        .collect();
    Ok(exclude_all(included, exclude_nets))
}

/// Every included prefix with every excluded network punched out of it, as `(cidr, label)` text.
fn exclude_all(included: Vec<(Ipv4Net, String)>, exclude: Vec<Ipv4Net>) -> Vec<(String, String)> {
    let exclude_nets = Ipv4Net::aggregate(&exclude);
    let mut out = Vec::new();
    for (net, label) in included {
        let mut rest = vec![IpNet::V4(net)];
        for &excluded in &exclude_nets {
            rest = rest
                .into_iter()
                .flat_map(|n| sliplib_net::exclude(n, IpNet::V4(excluded)))
                .collect();
        }
        out.extend(rest.into_iter().map(|n| (n.to_string(), label.clone())));
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::router::LabeledPrefix;

    fn entries(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(c, l)| (c.to_string(), l.to_string()))
            .collect()
    }

    fn resolved(list: &[(&str, &str)]) -> Vec<(String, String)> {
        dedupe_and_aggregate(entries(list))
            .into_iter()
            .map(|(net, label)| (net.to_string(), label))
            .collect()
    }

    #[test]
    fn each_label_is_aggregated_on_its_own() {
        assert_eq!(
            resolved(&[
                ("192.0.2.0/27", "a"),
                ("192.0.2.32/27", "a"),
                ("192.0.2.64/27", "a"),
                ("192.0.2.96/27", "b"),
                ("192.0.2.128/26", "a"),
                ("192.0.2.128/28", "a"),
            ]),
            entries(&[
                ("192.0.2.0/26", "a"),
                ("192.0.2.64/27", "a"),
                ("192.0.2.96/27", "b"),
                ("192.0.2.128/26", "a"),
            ])
        );
    }

    #[test]
    fn a_duplicate_keeps_its_first_label_and_malformed_or_ipv6_entries_are_dropped() {
        assert_eq!(
            resolved(&[
                ("192.0.2.0/24", "a"),
                ("192.0.2.0/24", "b"),
                ("not a cidr", "a"),
                ("192.0.2.0/33", "a"),
                ("2001:db8::/32", "a"),
            ]),
            entries(&[("192.0.2.0/24", "a")])
        );
    }

    #[test]
    fn excluded_networks_are_punched_out_of_every_included_prefix() {
        let net = |s: &str| s.parse::<Ipv4Net>().unwrap();
        assert_eq!(
            exclude_all(
                vec![
                    (net("192.0.2.192/26"), "a".into()),
                    (net("192.0.2.0/26"), "b".into()),
                    (net("192.0.2.128/26"), "c".into()),
                    (net("192.0.2.80/28"), "d".into()),
                ],
                vec![
                    net("192.0.2.208/28"),
                    net("192.0.2.0/27"),
                    net("192.0.2.32/27"),
                    net("192.0.2.64/27"),
                ],
            ),
            entries(&[
                ("192.0.2.128/26", "c"),
                ("192.0.2.192/28", "a"),
                ("192.0.2.224/27", "a"),
            ])
        );
    }

    #[test]
    fn an_asn_is_as_and_digits() {
        for (asn, valid) in [
            ("AS15169", true),
            ("AS1", true),
            ("15169", false),
            ("AS", false),
            ("ASxyz", false),
        ] {
            assert_eq!(validate_asn(asn).is_ok(), valid, "{asn}");
        }
    }

    #[test]
    fn a_country_is_two_letters_in_either_case_held_in_upper() {
        assert_eq!(validate_country("DE").unwrap(), "DE");
        assert_eq!(validate_country("de").unwrap(), "DE");
        for country in ["D", "DEU", "D1"] {
            assert!(validate_country(country).is_err(), "{country}");
        }
    }

    fn source(kind: &str) -> BypassSourceEntry {
        BypassSourceEntry {
            kind: kind.to_owned(),
            label: None,
            asns: None,
            prefixes: None,
            country: None,
            hostnames: None,
        }
    }

    #[tokio::test]
    async fn a_literal_source_gives_its_prefixes_and_a_dns_source_an_ipv4_host_as_itself() {
        let literal = BypassSourceEntry {
            prefixes: Some(
                [("192.0.2.0/24", Some("a")), ("198.51.100.0/24", None)]
                    .map(|(net, label)| LabeledPrefix {
                        net: net.to_owned(),
                        label: label.map(str::to_owned),
                    })
                    .into(),
            ),
            ..source("literal")
        };
        assert_eq!(
            collect_source(&literal).await.unwrap(),
            entries(&[("192.0.2.0/24", "a"), ("198.51.100.0/24", "")])
        );
        let dns = BypassSourceEntry {
            label: Some("b".to_owned()),
            hostnames: Some(vec!["192.0.2.7".to_owned(), "2001:db8::1".to_owned()]),
            ..source("dns")
        };
        assert_eq!(
            collect_source(&dns).await.unwrap(),
            entries(&[("192.0.2.7/32", "b")])
        );
    }
}
