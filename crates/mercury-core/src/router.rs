//! Rule matching and target resolution. Pure: no I/O.

use std::collections::HashSet;

use crate::{glob, Address, Delivery, Event, IdentityDirectory, Rule, Target};

/// Why a matched rule gave no delivery. The audit log records each skip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub rule_id: i64,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Routed {
    pub deliveries: Vec<Delivery>,
    pub skips: Vec<Skip>,
}

/// Does this rule select this event?
pub fn rule_matches(rule: &Rule, event: &Event) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.source != "*" && !rule.source.eq_ignore_ascii_case(&event.source) {
        return false;
    }
    if !glob::matches(&rule.event_pattern, &event.kind) {
        return false;
    }
    match &event.scope {
        Some(scope) => glob::matches(&rule.scope_pattern, scope),
        None => rule.scope_pattern == "*",
    }
}

/// Route one event. Each address gets at most one copy, also when several
/// rules select it. The actor of an event gets no DM about their own action.
pub fn route(event: &Event, rules: &[Rule], dir: &dyn IdentityDirectory) -> Routed {
    let mut out = Routed::default();
    let mut seen: HashSet<(String, Address)> = HashSet::new();
    let actor_principal = event.actor.as_ref().and_then(|a| dir.principal_for(a));

    let mut push = |out: &mut Routed, d: Delivery| {
        if seen.insert((d.connector.clone(), d.address.clone())) {
            out.deliveries.push(d);
        }
    };

    for rule in rules.iter().filter(|r| rule_matches(r, event)) {
        match &rule.target {
            Target::Channel {
                connector,
                channel_id,
            } => push(
                &mut out,
                Delivery {
                    rule_id: rule.id,
                    connector: connector.clone(),
                    address: Address::Channel {
                        channel_id: channel_id.clone(),
                    },
                },
            ),
            Target::Principal { principal_id } => match dm_for(rule.id, principal_id, dir) {
                Ok(d) => push(&mut out, d),
                Err(skip) => out.skips.push(skip),
            },
            Target::Participants { roles } => {
                for p in &event.participants {
                    if !roles.is_empty() && !roles.iter().any(|r| r == &p.role) {
                        continue;
                    }
                    let Some(principal_id) = dir.principal_for(&p.account) else {
                        out.skips.push(Skip {
                            rule_id: rule.id,
                            reason: format!(
                                "{} account {} ({}) has no LinkKeys link",
                                p.account.provider, p.login, p.role
                            ),
                        });
                        continue;
                    };
                    if actor_principal.as_deref() == Some(principal_id.as_str()) {
                        continue;
                    }
                    match dm_for(rule.id, &principal_id, dir) {
                        Ok(d) => push(&mut out, d),
                        Err(skip) => out.skips.push(skip),
                    }
                }
            }
        }
    }
    out
}

fn dm_for(rule_id: i64, principal_id: &str, dir: &dyn IdentityDirectory) -> Result<Delivery, Skip> {
    for connector in dir.dm_connectors(principal_id) {
        if let Some(user_id) = dir.account_for(principal_id, &connector) {
            return Ok(Delivery {
                rule_id,
                connector,
                address: Address::User {
                    user_id,
                    principal_id: principal_id.to_string(),
                },
            });
        }
    }
    Err(Skip {
        rule_id,
        reason: format!("principal {principal_id} has no linked account that can take a DM"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExternalAccount, Message, Participant};
    use std::collections::HashMap;

    struct Dir {
        links: HashMap<(String, String), String>,
        accounts: HashMap<(String, String), String>,
    }

    impl IdentityDirectory for Dir {
        fn principal_for(&self, a: &ExternalAccount) -> Option<String> {
            self.links
                .get(&(a.provider.clone(), a.external_id.clone()))
                .cloned()
        }
        fn account_for(&self, principal_id: &str, provider: &str) -> Option<String> {
            self.accounts
                .get(&(principal_id.to_string(), provider.to_string()))
                .cloned()
        }
        fn dm_connectors(&self, _: &str) -> Vec<String> {
            vec!["discord".into()]
        }
    }

    fn gh(id: &str) -> ExternalAccount {
        ExternalAccount {
            provider: "github".into(),
            external_id: id.into(),
        }
    }

    fn dir() -> Dir {
        let mut links = HashMap::new();
        links.insert(("github".into(), "1".into()), "p-alice".into());
        links.insert(("github".into(), "2".into()), "p-bob".into());
        links.insert(("github".into(), "4".into()), "p-dave".into());
        let mut accounts = HashMap::new();
        accounts.insert(("p-alice".into(), "discord".into()), "d-alice".into());
        accounts.insert(("p-bob".into(), "discord".into()), "d-bob".into());
        // p-dave has no Discord link.
        Dir { links, accounts }
    }

    fn event() -> Event {
        Event {
            id: "e1".into(),
            source: "github".into(),
            kind: "pull_request.review_requested".into(),
            scope: Some("catalystcommunity/mercury".into()),
            actor: Some(gh("1")),
            participants: vec![
                Participant {
                    account: gh("1"),
                    login: "alice".into(),
                    role: "author".into(),
                },
                Participant {
                    account: gh("2"),
                    login: "bob".into(),
                    role: "reviewer".into(),
                },
                Participant {
                    account: gh("3"),
                    login: "carol".into(),
                    role: "reviewer".into(),
                },
                Participant {
                    account: gh("4"),
                    login: "dave".into(),
                    role: "reviewer".into(),
                },
            ],
            message: Message::default(),
            received_at: time::OffsetDateTime::now_utc(),
            source_delivery_id: None,
        }
    }

    fn rule(id: i64, event_pattern: &str, scope: &str, target: Target) -> Rule {
        Rule {
            id,
            name: format!("r{id}"),
            enabled: true,
            source: "github".into(),
            event_pattern: event_pattern.into(),
            scope_pattern: scope.into(),
            target,
        }
    }

    #[test]
    fn channel_and_participant_routing() {
        let rules = vec![
            rule(
                1,
                "pull_request.*",
                "catalystcommunity/*",
                Target::Channel {
                    connector: "discord".into(),
                    channel_id: "c1".into(),
                },
            ),
            rule(
                2,
                "pull_request.review_requested",
                "*",
                Target::Participants {
                    roles: vec!["reviewer".into()],
                },
            ),
            // Same channel again: de-duplicated.
            rule(
                3,
                "*",
                "*",
                Target::Channel {
                    connector: "discord".into(),
                    channel_id: "c1".into(),
                },
            ),
            rule(
                4,
                "issues.*",
                "*",
                Target::Channel {
                    connector: "discord".into(),
                    channel_id: "c2".into(),
                },
            ),
        ];
        let routed = route(&event(), &rules, &dir());
        assert_eq!(routed.deliveries.len(), 2, "{:?}", routed.deliveries);
        assert_eq!(
            routed.deliveries[0].address,
            Address::Channel {
                channel_id: "c1".into()
            }
        );
        assert_eq!(
            routed.deliveries[1].address,
            Address::User {
                user_id: "d-bob".into(),
                principal_id: "p-bob".into()
            }
        );
        // carol: no LinkKeys link. dave: no Discord account.
        assert_eq!(routed.skips.len(), 2, "{:?}", routed.skips);
    }

    #[test]
    fn actor_gets_no_dm_and_disabled_rules_do_nothing() {
        let mut r = rule(1, "*", "*", Target::Participants { roles: vec![] });
        let routed = route(&event(), std::slice::from_ref(&r), &dir());
        assert!(routed
            .deliveries
            .iter()
            .all(|d| !matches!(&d.address, Address::User { principal_id, .. } if principal_id == "p-alice")));
        r.enabled = false;
        assert!(route(&event(), &[r], &dir()).deliveries.is_empty());
    }

    #[test]
    fn unscoped_event_matches_only_star() {
        let mut e = event();
        e.scope = None;
        let ch = Target::Channel {
            connector: "discord".into(),
            channel_id: "c".into(),
        };
        assert!(!rule_matches(
            &rule(1, "*", "catalystcommunity/*", ch.clone()),
            &e
        ));
        assert!(rule_matches(&rule(1, "*", "*", ch), &e));
    }
}
