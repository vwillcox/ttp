//! Request counts per hostname from Cloudflare's GraphQL Analytics API.
//!
//! The `httpRequestsAdaptiveGroups` dataset is available on every plan. Its
//! counts are estimates: Cloudflare samples busy zones and scales the
//! result up. The API token needs Zone · Analytics · Read.

use anyhow::{Context, Result, bail};
use futures_util::future::{BoxFuture, try_join_all};
use reqwest::Method;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Client, Zone};
use crate::visits::HOUR;

const GRAPHQL: &str = "https://api.cloudflare.com/client/v4/graphql";
/// Rows one query may return: the `limit` in [`QUERY`]. A time range that fills it is split in two.
const PAGE: usize = 10_000;
/// The widest time range the free plan allows in one query.
const MAX_RANGE: u64 = 24 * HOUR;

const QUERY: &str = "query Traffic($zone: string, $filter: filter) {
  viewer { zones(filter: { zoneTag: $zone }) {
    groups: httpRequestsAdaptiveGroups(limit: 10000, filter: $filter, orderBy: [count_DESC]) {
      count
      dimensions { host: clientRequestHTTPHost hour: datetimeHour country: clientCountryName status: edgeResponseStatus }
    }
  } }
}";

const ERRORS_QUERY: &str = "query ServerErrors($zone: string, $filter: filter) {
  viewer { zones(filter: { zoneTag: $zone }) {
    groups: httpRequestsAdaptiveGroups(limit: 1000, filter: $filter, orderBy: [datetime_DESC]) {
      count
      dimensions {
        host: clientRequestHTTPHost time: datetime method: clientRequestHTTPMethodName path: clientRequestPath
        status: edgeResponseStatus origin: originResponseStatus
      }
    }
  } }
}";

/// A request answered with a server error (500 or above).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError {
    pub host: String,
    /// Unix seconds.
    pub time: u64,
    pub method: String,
    /// Without the query string.
    pub path: String,
    pub status: u16,
    /// What came back through the tunnel; 0 if nothing did.
    pub origin: u16,
    pub count: u64,
}

/// Requests for one host in one hour from one country with one status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCount {
    pub host: String,
    /// Start of the hour, Unix seconds.
    pub hour: u64,
    pub country: String,
    pub status: u16,
    pub count: u64,
}

/// The analytics API refused the token.
#[derive(Debug)]
pub struct NotPermitted(String);

impl std::fmt::Display for NotPermitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the API token can't read analytics ({})", self.0)
    }
}

impl std::error::Error for NotPermitted {}

#[derive(Deserialize)]
struct Reply<G> {
    data: Option<Data<G>>,
    #[serde(default)]
    errors: Option<Vec<GqlError>>,
}
#[derive(Deserialize)]
struct GqlError {
    message: String,
    #[serde(default)]
    extensions: Option<Extensions>,
}
#[derive(Deserialize)]
struct Extensions {
    #[serde(default)]
    code: Option<String>,
}
#[derive(Deserialize)]
struct Data<G> {
    viewer: Viewer<G>,
}
#[derive(Deserialize)]
struct Viewer<G> {
    zones: Vec<ZoneGroups<G>>,
}
#[derive(Deserialize)]
struct ZoneGroups<G> {
    groups: Vec<Group<G>>,
}
#[derive(Deserialize)]
struct Group<G> {
    count: u64,
    dimensions: G,
}
#[derive(Deserialize)]
struct ErrorDimensions {
    host: String,
    time: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    status: u16,
    #[serde(default)]
    origin: u16,
}
#[derive(Deserialize)]
struct Dimensions {
    host: String,
    hour: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    status: u16,
}

fn rfc3339(t: u64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(t as i64)?.format(&Rfc3339)?)
}

fn unix(time: &str) -> Result<u64> {
    let t = OffsetDateTime::parse(time, &Rfc3339).with_context(|| format!("reading the time {time:?}"))?;
    Ok(t.unix_timestamp().max(0) as u64)
}

fn groups<G: DeserializeOwned>(body: &str) -> Result<Vec<Group<G>>> {
    let reply: Reply<G> = serde_json::from_str(body).context("unexpected response from Cloudflare's analytics")?;
    if let Some(errors) = reply.errors.filter(|e| !e.is_empty()) {
        let message = errors.iter().map(|e| e.message.as_str()).collect::<Vec<_>>().join("; ");
        let denied = errors.iter().any(|e| {
            e.extensions.as_ref().and_then(|x| x.code.as_deref()) == Some("authz")
                || e.message.contains("not authorized")
                || e.message.contains("does not have permission")
        });
        if denied {
            bail!(NotPermitted(message));
        }
        bail!("Cloudflare's analytics said: {message}");
    }
    let zones = reply.data.context("Cloudflare's analytics returned no data")?.viewer.zones;
    Ok(zones.into_iter().flat_map(|z| z.groups).collect())
}

fn parse(body: &str) -> Result<Vec<HostCount>> {
    groups::<Dimensions>(body)?
        .into_iter()
        .map(|g| {
            Ok(HostCount {
                host: g.dimensions.host.to_ascii_lowercase(),
                hour: unix(&g.dimensions.hour)?,
                country: g.dimensions.country,
                status: g.dimensions.status,
                count: g.count,
            })
        })
        .collect()
}

fn parse_errors(body: &str) -> Result<Vec<HostError>> {
    groups::<ErrorDimensions>(body)?
        .into_iter()
        .map(|Group { count, dimensions: d }| {
            Ok(HostError {
                host: d.host.to_ascii_lowercase(),
                time: unix(&d.time)?,
                method: d.method,
                path: d.path,
                status: d.status,
                origin: d.origin,
                count,
            })
        })
        .collect()
}

/// `from..to` cut into pieces no longer than one query may cover.
pub(crate) fn slices(from: u64, to: u64) -> Vec<(u64, u64)> {
    (from..to).step_by(MAX_RANGE as usize).map(|t| (t, to.min(t + MAX_RANGE))).collect()
}

impl Client {
    /// Requests to a zone between two times (Unix seconds), by host, hour,
    /// country and status. `hosts` limits it to those names; `None` means
    /// every host in the zone.
    pub async fn traffic(&self, zone: &Zone, hosts: Option<&[String]>, from: u64, to: u64) -> Result<Vec<HostCount>> {
        let parts = slices(from, to).into_iter().map(|(a, b)| self.traffic_slice(zone, hosts, a, b));
        Ok(try_join_all(parts).await?.concat())
    }

    fn traffic_slice<'a>(
        &'a self,
        zone: &'a Zone,
        hosts: Option<&'a [String]>,
        from: u64,
        to: u64,
    ) -> BoxFuture<'a, Result<Vec<HostCount>>> {
        Box::pin(async move {
            let mut filter = json!({
                "datetime_geq": rfc3339(from)?,
                "datetime_lt": rfc3339(to)?,
                // Visitors only, not requests made by Workers.
                "requestSource": "eyeball",
            });
            if let Some(h) = hosts {
                filter["clientRequestHTTPHost_in"] = json!(h);
            }
            let vars = json!({ "zone": zone.id, "filter": filter });
            let rows =
                parse(&self.graphql(QUERY, vars).await?).with_context(|| format!("traffic for {}", zone.name))?;
            if rows.len() < PAGE || to - from <= HOUR {
                return Ok(rows);
            }
            let mid = from + ((to - from) / 2).next_multiple_of(HOUR);
            let (mut a, b) =
                tokio::try_join!(self.traffic_slice(zone, hosts, from, mid), self.traffic_slice(zone, hosts, mid, to))?;
            a.extend(b);
            Ok(a)
        })
    }

    /// The latest server errors in a zone, newest first, in a period of at
    /// most a day.
    pub async fn server_errors(
        &self,
        zone: &Zone,
        hosts: Option<&[String]>,
        from: u64,
        to: u64,
    ) -> Result<Vec<HostError>> {
        let mut filter = json!({
            "datetime_geq": rfc3339(from)?,
            "datetime_lt": rfc3339(to)?,
            "requestSource": "eyeball",
            "edgeResponseStatus_geq": 500,
        });
        if let Some(h) = hosts {
            filter["clientRequestHTTPHost_in"] = json!(h);
        }
        let body = self.graphql(ERRORS_QUERY, json!({ "zone": zone.id, "filter": filter })).await?;
        parse_errors(&body).with_context(|| format!("server errors for {}", zone.name))
    }

    async fn graphql(&self, query: &str, variables: Value) -> Result<String> {
        let resp = self
            .http
            .request(Method::POST, GRAPHQL)
            .bearer_auth(self.token.expose())
            .json(&json!({ "query": query, "variables": variables }))
            .send()
            .await
            .context("calling Cloudflare's analytics")?;
        let status = resp.status();
        let text = resp.text().await.context("reading Cloudflare's analytics")?;
        // Errors usually come as JSON with a better message than the status.
        if !status.is_success() && serde_json::from_str::<Reply<Value>>(&text).is_err() {
            bail!("Cloudflare's analytics returned HTTP {status}");
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_size_is_the_querys_limit() {
        assert!(QUERY.contains(&format!("limit: {PAGE},")));
    }

    #[test]
    fn reads_groups() {
        let rows = parse(
            r#"{"data":{"viewer":{"zones":[{"groups":[{"count":12,"dimensions":{"host":"App.example.com",
               "hour":"2027-01-01T05:00:00Z","country":"GB","status":200}}]}]}},"errors":null}"#,
        )
        .unwrap();
        assert_eq!(
            rows,
            [HostCount {
                host: "app.example.com".into(),
                hour: 1_798_779_600,
                country: "GB".into(),
                status: 200,
                count: 12
            }]
        );
    }

    #[test]
    fn reads_server_errors() {
        let rows = parse_errors(
            r#"{"data":{"viewer":{"zones":[{"groups":[{"count":1,"dimensions":{"host":"app.example.com",
               "time":"2027-01-01T05:00:07Z","method":"GET","path":"/a","status":502,"origin":0}}]}]}},"errors":null}"#,
        )
        .unwrap();
        assert_eq!((rows[0].time, rows[0].status, rows[0].origin), (1_798_779_607, 502, 0));
    }

    #[test]
    fn a_refused_token_is_told_apart() {
        let e = parse(r#"{"data":null,"errors":[{"message":"nope","extensions":{"code":"authz"}}]}"#).unwrap_err();
        assert!(e.is::<NotPermitted>(), "{e:#}");
        let e = parse(r#"{"data":null,"errors":[{"message":"rate limited"}]}"#).unwrap_err();
        assert!(!e.is::<NotPermitted>() && e.to_string().contains("rate limited"));
    }

    #[test]
    fn a_week_is_queried_a_day_at_a_time() {
        let s = slices(0, 2 * MAX_RANGE + 5);
        assert_eq!(s, [(0, MAX_RANGE), (MAX_RANGE, 2 * MAX_RANGE), (2 * MAX_RANGE, 2 * MAX_RANGE + 5)]);
    }
}
