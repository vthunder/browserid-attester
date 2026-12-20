//! Email notices to a domain's remembered contact address.
//!
//! A notice goes to the contact of the record that was signed *before* the
//! change, so whoever changed the record cannot redirect it.

use lettre::message::Mailbox;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::policy::{DeniedWhy, Event, Why};
use crate::service::Notifier;

fn utc(t: i64) -> String {
	// Days-to-civil, to avoid a date dependency for one line of output.
	let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
	let z = days + 719468;
	let era = z.div_euclid(146097);
	let doe = z.rem_euclid(146097);
	let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
	let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
	format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

fn line(e: &Event) -> String {
	match e {
		Event::Signed { record, why, .. } => {
			let why = match why {
				Why::First => "It is the first record seen for this domain.",
				Why::SameKeys => "Its keys are the ones already signed for.",
				Why::Restored => "It restores the keys signed for before.",
				Why::KeyStatement => "A key statement signed by a previous key covers the new keys.",
				Why::DelayElapsed => "The waiting period for the changed keys has passed.",
				Why::Approved => "An operator approved these keys.",
			};
			format!("The attester now signs this record:\n\n    {record}\n\n{why}")
		},
		Event::Denied { why } => {
			let why = match why {
				DeniedWhy::Removed => "its _browserid record is no longer published",
				DeniedWhy::KeyChange => "its _browserid record now lists different keys, with no key statement from a previous key",
				DeniedWhy::Held => "it is on the operator's hold list and the published keys are not approved",
			};
			format!("The attester has stopped signing for this domain, because {why}. Sign-ins that rely on the attester will fail until it signs again.")
		},
		Event::PendingChange { record, effective, .. } => {
			let when = match effective {
				Some(t) => format!("It will be signed from {} if it is still published then.", utc(*t)),
				None => "It will not be signed until an operator approves its keys.".to_string(),
			};
			format!("A record with different keys is published:\n\n    {record}\n\n{when} Publishing the previous record again cancels the change.")
		},
		Event::ChangeCancelled => "The pending key change was cancelled: the changed record is no longer published.".to_string(),
		Event::Forgotten { .. } => "The attester's operator removed what it remembered for the domain: the next record it sees is signed as a first record.".to_string(),
	}
}

/// The subject and body of a notice.
pub fn compose(domain: &str, events: &[Event], log_url: Option<&str>) -> (String, String) {
	let subject = format!("BrowserID attester: change for {domain}");
	let mut body = format!("This is an automatic notice about the BrowserID issuer record of {domain}.\n\n");
	for e in events {
		body.push_str(&line(e));
		body.push_str("\n\n");
	}
	body.push_str("If you made this change, nothing more is needed. If you did not, check the DNS records at _browserid.");
	body.push_str(domain);
	body.push_str(" and who can change them.\n");
	if let Some(u) = log_url { body.push_str(&format!("\nThe public log has the details: {u}\n")); }
	body.push_str("\nYou receive this because this address is the contact in the domain's BrowserID support document.\n");
	(subject, body)
}

/// Sends notices over SMTP. Sending never blocks or fails a check.
pub struct Smtp {
	transport: AsyncSmtpTransport<Tokio1Executor>,
	from: Mailbox,
	log_url: Option<String>,
}

impl Smtp {
	/// `url`: an `smtp://` or `smtps://` URL with credentials.
	pub fn new(url: &str, from: &str, log_url: Option<String>) -> Result<Smtp, String> {
		let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url).map_err(|e| e.to_string())?.build();
		Ok(Smtp { transport, from: from.parse().map_err(|e| format!("sender address: {e}"))?, log_url })
	}
}

impl Notifier for Smtp {
	fn notify(&self, to: &str, domain: &str, events: &[Event]) {
		let (subject, body) = compose(domain, events, self.log_url.as_deref());
		let Ok(to) = to.parse::<Mailbox>() else { return };
		let Ok(msg) = Message::builder().from(self.from.clone()).to(to).subject(subject).header(lettre::message::header::ContentType::TEXT_PLAIN).body(body) else { return };
		let (transport, domain) = (self.transport.clone(), domain.to_string());
		tokio::spawn(async move {
			if let Err(e) = transport.send(msg).await { eprintln!("notice for {domain} not sent: {e}"); }
		});
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_notice_says_what_happened_and_when_a_change_takes_effect() {
		let events = [
			Event::Denied { why: DeniedWhy::KeyChange },
			Event::PendingChange { record: "v=browserid2; key=sha256:new".into(), keys: vec![], effective: Some(1_800_000_000 + 72 * 3600) },
		];
		let (subject, body) = compose("example.com", &events, Some("https://attester.example/log"));
		assert_eq!(subject, "BrowserID attester: change for example.com");
		assert!(body.contains("stopped signing") && body.contains("different keys"));
		assert!(body.contains("    v=browserid2; key=sha256:new\n"));
		assert!(body.contains("2027-01-18 08:00 UTC"), "{body}");
		assert!(body.contains("https://attester.example/log") && body.contains("_browserid.example.com"));
		let (_, held) = compose("example.com", &[Event::PendingChange { record: "r".into(), keys: vec![], effective: None }], None);
		assert!(held.contains("until an operator approves") && !held.contains("public log"));
	}

	#[test]
	fn dates() {
		assert_eq!(utc(0), "1970-01-01 00:00 UTC");
		assert_eq!(utc(951_782_399), "2000-02-28 23:59 UTC");
		assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
		assert_eq!(utc(1_800_000_000), "2027-01-15 08:00 UTC");
	}
}
