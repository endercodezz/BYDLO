//! Local engine IPC. Only a running desktop session can create this client.
//! No DNS, redirects, system proxy, remote URLs, credentials in logs or persistent history.
use crate::safety::{GuardedAction, SafetyPolicy};
use bydlo_core::{engine::Engine, profile::Secret};
use prost::Message;
use serde::Deserialize;
use serde_json::json;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct Traffic {
    #[serde(rename = "downloadTotal")]
    pub(crate) received: u64,
    #[serde(rename = "uploadTotal")]
    pub(crate) sent: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Meter {
    pub(crate) started: Option<Instant>,
    pub(crate) traffic: Option<Traffic>,
    /// The helper left the system DNS as it was.
    pub(crate) dns_unchanged: bool,
}
impl Meter {
    pub(crate) fn running() -> Self {
        Self {
            started: Some(Instant::now()),
            traffic: None,
            dns_unchanged: false,
        }
    }
}

pub(crate) struct CounterClient {
    client: reqwest::Client,
    address: SocketAddrV4,
    token: Option<Secret<String>>,
}

impl CounterClient {
    pub(crate) async fn prepare(
        policy: SafetyPolicy,
        engine: Engine,
        config: &mut Secret<String>,
    ) -> Option<Self> {
        policy
            .with_process()
            .ensure_allowed(GuardedAction::StartEngine)
            .ok()?;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .ok()?;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().ok()?.port());
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(900));
        if engine == Engine::Xray {
            builder = builder.http2_prior_knowledge();
        }
        let client = builder.build().ok()?;
        let token = configure(engine, config, address)?;
        Some(Self {
            client,
            address,
            token,
        })
    }

    async fn sample(&self) -> Option<Traffic> {
        let (request, limit) = match &self.token {
            Some(key) => (
                self.client
                    .get(format!("http://{}/connections", self.address))
                    .bearer_auth(key.expose()),
                2 * 1024 * 1024,
            ),
            None => {
                // Empty QueryStatsRequest: all configured counters, reset=false.
                (
                    self.client
                        .post(format!(
                            "http://{}/xray.app.stats.command.StatsService/QueryStats",
                            self.address
                        ))
                        .header("content-type", "application/grpc")
                        .header("te", "trailers")
                        .body(vec![0u8; 5]),
                    4096,
                )
            }
        };
        let mut response = request.send().await.ok()?.error_for_status().ok()?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > limit - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        if self.token.is_some() {
            // Deserialize only aggregate totals. Never store connection details.
            serde_json::from_slice(&bytes).ok()
        } else {
            decode_xray(&bytes)
        }
    }

    pub(crate) async fn observe(self, tx: watch::Sender<Meter>, shown: watch::Receiver<bool>) {
        let mut turns = Turns::new(shown);
        while turns.next().await {
            let traffic = self.sample().await;
            tx.send_if_modified(|meter| {
                if meter.traffic == traffic {
                    return false;
                }
                meter.traffic = traffic;
                true
            });
        }
    }
}

const PERIOD: Duration = Duration::from_secs(2);

/// When to ask the engine: every two seconds while the counters are visible, and at once
/// when they become visible.
struct Turns {
    shown: watch::Receiver<bool>,
    first: bool,
}
impl Turns {
    fn new(shown: watch::Receiver<bool>) -> Self {
        Self { shown, first: true }
    }
    /// False when the counters are hidden for good.
    async fn next(&mut self) -> bool {
        if !std::mem::take(&mut self.first) {
            let closed = matches!(
                tokio::time::timeout(PERIOD, self.shown.wait_for(|shown| !*shown)).await,
                Ok(Err(_))
            );
            if closed {
                tokio::time::sleep(PERIOD).await;
            }
        }
        self.shown.wait_for(|shown| *shown).await.is_ok()
    }
}

// A fresh loopback address for each engine lifetime. Only the generated desktop
// proxy configuration is extended; the helper and custom configurations are unchanged.
fn configure(
    engine: Engine,
    config: &mut Secret<String>,
    address: SocketAddrV4,
) -> Option<Option<Secret<String>>> {
    let mut doc: serde_json::Value = serde_json::from_str(config.expose()).ok()?;
    let token = match engine {
        Engine::SingBox => {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).ok()?;
            let key = format!("{:032x}", u128::from_le_bytes(bytes));
            doc["experimental"]["clash_api"] =
                json!({"external_controller":address.to_string(),"secret":key});
            Some(Secret::new(key))
        }
        Engine::Xray => {
            doc["inbounds"].get_mut(0)?["tag"] = json!("bydlo");
            doc["stats"] = json!({});
            doc["policy"]["system"] =
                json!({"statsInboundUplink":true,"statsInboundDownlink":true});
            doc["api"] = json!({"tag":"bydlo-stats","listen":address.to_string(),"services":["StatsService"]});
            None
        }
    };
    *config = Secret::new(serde_json::to_string(&doc).ok()?);
    Some(token)
}

// Xray app/stats/command/command.proto. Only the unary response is needed.
#[derive(Clone, PartialEq, Message)]
struct QueryStatsResponse {
    #[prost(message, repeated, tag = "1")]
    stat: Vec<Stat>,
}
#[derive(Clone, PartialEq, Message)]
struct Stat {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    value: i64,
}

fn decode_xray(bytes: &[u8]) -> Option<Traffic> {
    let (header, payload) = bytes.split_at_checked(5)?;
    if header[0] != 0 || u32::from_be_bytes(header[1..].try_into().ok()?) as usize != payload.len()
    {
        return None;
    }
    let mut received = None;
    let mut sent = None;
    for stat in QueryStatsResponse::decode(payload).ok()?.stat {
        match stat.name.as_str() {
            "inbound>>>bydlo>>>traffic>>>downlink" => received = stat.value.try_into().ok(),
            "inbound>>>bydlo>>>traffic>>>uplink" => sent = stat.value.try_into().ok(),
            _ => (),
        }
    }
    Some(Traffic {
        received: received?,
        sent: sent?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn hidden_counters_are_not_requested_and_come_back_at_once() {
        let (show, shown) = watch::channel(true);
        let mut turns = Turns::new(shown);
        let start = tokio::time::Instant::now();
        assert!(turns.next().await && start.elapsed() < PERIOD);
        assert!(turns.next().await && start.elapsed() >= PERIOD);

        show.send_replace(false);
        {
            let mut next = std::pin::pin!(turns.next());
            let hidden = tokio::time::timeout(PERIOD * 100, next.as_mut()).await;
            assert!(hidden.is_err());
            let start = tokio::time::Instant::now();
            show.send_replace(true);
            assert!(next.await && start.elapsed() < PERIOD);
        }

        // Without the window the period stays and does not become a busy loop.
        drop(show);
        let start = tokio::time::Instant::now();
        assert!(turns.next().await && start.elapsed() >= PERIOD);
    }

    #[test]
    fn only_accept_complete_session_counters() {
        let response = QueryStatsResponse {
            stat: vec![
                Stat {
                    name: "inbound>>>bydlo>>>traffic>>>uplink".into(),
                    value: 23,
                },
                Stat {
                    name: "inbound>>>bydlo>>>traffic>>>downlink".into(),
                    value: 1850,
                },
                Stat {
                    name: "outbound>>>direct>>>traffic>>>downlink".into(),
                    value: 111,
                },
            ],
        };
        let mut frame = vec![0];
        frame.extend_from_slice(&(response.encoded_len() as u32).to_be_bytes());
        response.encode(&mut frame).unwrap();
        let expected = Traffic {
            received: 1850,
            sent: 23,
        };
        assert_eq!(decode_xray(&frame), Some(expected));
        frame.pop();
        assert!(decode_xray(&frame).is_none());
        assert!(decode_xray(&[0; 5]).is_none());
        assert_eq!(
            serde_json::from_str::<Traffic>(
                r#"{"downloadTotal":1850,"uploadTotal":23,"connections":[]}"#
            )
            .unwrap(),
            expected
        );
        assert!(serde_json::from_str::<Traffic>("{}").is_err());
    }
    #[test]
    fn controller_is_authenticated_and_xray_exposes_only_stats() {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345);
        for kind in [Engine::SingBox, Engine::Xray] {
            let mut config = Secret::new(r#"{"inbounds":[{}]}"#.to_owned());
            let key = configure(kind, &mut config, address).unwrap();
            let doc: serde_json::Value = serde_json::from_str(config.expose()).unwrap();
            if let Some(token) = key {
                assert_eq!(token.expose().len(), 32);
                assert_eq!(
                    doc["experimental"]["clash_api"]["external_controller"],
                    address.to_string()
                );
                assert!(doc["experimental"]["clash_api"]["secret"] == *token.expose());
            } else {
                assert_eq!(doc["api"]["listen"], address.to_string());
                assert_eq!(doc["api"]["services"], json!(["StatsService"]));
            }
        }
    }
}
