//! One monotonic budget per failing operation. A successful capacity report
//! alone does not reset a failing claim's budget.
use super::ServiceError;
use reqwest::blocking::{RequestBuilder, Response};
use std::{
    error::Error,
    io,
    time::{Duration, Instant, SystemTime},
};

const FAST_WINDOW: Duration = Duration::from_millis(4500);
const MAX_FAST_RETRIES: u8 = 6;
pub(super) const MAX_BACKOFF: Duration = Duration::from_secs(30);

// Inspect typed causes, never diagnostic strings (which can include URLs).
pub(super) fn transport_error(err: reqwest::Error) -> ServiceError {
    if !err.is_timeout() {
        let mut cause = err.source();
        while let Some(e) = cause {
            if e.downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_incomplete_message)
                || e.downcast_ref::<io::Error>().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::UnexpectedEof
                    )
                })
            {
                return ServiceError::Disconnected;
            }
            cause = e.source();
        }
    }
    ServiceError::Transport
}

pub(super) fn status_error(resp: &Response) -> ServiceError {
    let code = resp.status().as_u16();
    if matches!(code, 429 | 503) {
        if let Some(delay) = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|s| retry_after(s, SystemTime::now()))
        {
            return ServiceError::RetryAfter(code, delay);
        }
    }
    ServiceError::HttpStatus(code)
}

fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    httpdate::parse_http_date(value)
        .ok()
        .map(|date| date.duration_since(now).unwrap_or_default())
}

fn jitter(low: u64, high: u64, sample: u64) -> Duration {
    Duration::from_millis(low + sample % (high - low + 1))
}

fn sample() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(())
}

#[derive(Default)]
pub(super) struct Retry {
    deadline: Option<Instant>,
    fast: u8,
    slow: u8,
}

impl Retry {
    pub(super) fn fast_delay(&mut self, err: &ServiceError) -> Option<Duration> {
        if !matches!(
            err,
            ServiceError::Disconnected | ServiceError::HttpStatus(502..=504)
        ) || self.fast >= MAX_FAST_RETRIES
            || self.slow != 0
        {
            return None;
        }
        let now = Instant::now();
        let deadline = *self.deadline.get_or_insert(now + FAST_WINDOW);
        let base = 150 << self.fast.min(2);
        let delay = jitter(base, (base * 2).min(900), sample());
        if now + delay + Duration::from_millis(100) > deadline {
            // Never resample for the same failure when completion returns
            // control to the outer slot loop.
            self.fast = MAX_FAST_RETRIES;
            return None;
        }
        self.fast += 1;
        Some(delay)
    }

    // The server's minimum wins even if larger than our own backoff cap.
    pub(super) fn delay(&mut self, err: &ServiceError, cap: Duration) -> Duration {
        if let Some(delay) = self.fast_delay(err) {
            return delay;
        }
        self.deadline = None;
        let ceiling = (2_000 << self.slow.min(4)).min(cap.as_millis() as u64);
        self.slow = self.slow.saturating_add(1);
        let delay = jitter(ceiling / 2, ceiling, sample());
        match err {
            ServiceError::RetryAfter(_, minimum) => delay.max(*minimum),
            _ => delay,
        }
    }

    pub(super) fn is_fast(&self) -> bool {
        self.deadline.is_some()
    }

    // Do not replace the normal long-poll or execution timeouts on healthy
    // requests. Each fast attempt gets only what sleep and prior I/O left.
    pub(super) fn request(&self, req: RequestBuilder) -> Result<RequestBuilder, ServiceError> {
        self.request_until(req, None)
    }

    pub(super) fn request_until(
        &self,
        req: RequestBuilder,
        cutoff: Option<Instant>,
    ) -> Result<RequestBuilder, ServiceError> {
        match self.deadline.into_iter().chain(cutoff).min() {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ServiceError::Transport);
                }
                Ok(req.timeout(remaining))
            }
            None => Ok(req),
        }
    }
}

pub(super) fn decode_error(err: reqwest::Error, invalid: ServiceError) -> ServiceError {
    if err.is_timeout() {
        return ServiceError::Transport;
    }
    match transport_error(err) {
        ServiceError::Disconnected => ServiceError::Disconnected,
        _ => invalid,
    }
}

pub(super) fn submit_completion(
    request: RequestBuilder,
    summary: super::CompleteLogSummary,
    control: &super::RenewControl,
    retry: &mut Retry,
) -> Result<super::TickOutcome, ServiceError> {
    use super::{
        run_until_force_stop, sleep_interruptible, InterruptibleOp, ShutdownPhase, TickOutcome,
    };
    let shutdown = &control.shutdown;
    loop {
        // Clone the already buffered JSON and headers, including both metrics.
        // Never reconstruct a receipt or dispatch the job again on ambiguity.
        let req = retry.request(request.try_clone().ok_or(ServiceError::Transport)?)?;
        let log = summary.clone();
        let err = match run_until_force_stop(shutdown, move || {
            let resp = req.send().map_err(transport_error)?;
            match resp.status().as_u16() {
                200..=299 => Ok(()), // includes the queue's "replayed" response
                409 => Err(ServiceError::LeaseLost),
                _ => Err(super::classify_complete_error(resp, &log)),
            }
        }) {
            InterruptibleOp::Completed(Ok(())) => return Ok(TickOutcome::Processed),
            InterruptibleOp::Completed(Err(err)) => err,
            InterruptibleOp::Disconnected => ServiceError::Transport,
            InterruptibleOp::ForceStopped => {
                eprintln!(
                    "verifier service: interrupted completion for {}, outcome unknown",
                    summary.request_id
                );
                return Ok(TickOutcome::Stopped);
            }
        };
        if !err.is_transient() {
            return Err(err);
        }
        if shutdown.phase() != ShutdownPhase::Running {
            return Ok(TickOutcome::Stopped);
        }
        let Some(delay) = retry.fast_delay(&err) else {
            eprintln!("verifier service: completion unconfirmed for {} ({err}), letting lease protocol reconcile", summary.request_id);
            return Err(err);
        };
        sleep_interruptible(delay, shutdown);
        if shutdown.phase() != ShutdownPhase::Running {
            return Ok(TickOutcome::Stopped);
        }
        // A racing 409 on renew may mean our first POST committed. Only
        // authentication failure or a confirmed loss precludes checking replay.
        match control.state.load(std::sync::atomic::Ordering::Acquire) {
            super::RENEW_UNAUTHORIZED => return Err(ServiceError::Unauthorized),
            super::RENEW_LOST => return Err(ServiceError::LeaseLost),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_and_backoff_are_bounded_even_after_counter_saturation() {
        let err = ServiceError::Disconnected;
        for seed in [0, 1, 150, 151, u64::MAX] {
            assert!((150..=300).contains(&jitter(150, 300, seed).as_millis()));
        }
        assert_ne!(jitter(150, 300, 0), jitter(150, 300, 1));
        let mut retry = Retry::default();
        for attempt in 0..MAX_FAST_RETRIES {
            let delay = retry.delay(&err, MAX_BACKOFF);
            let base = 150 << attempt.min(2);
            assert!((base..=(base * 2).min(900)).contains(&delay.as_millis()));
        }
        for _ in 0..1024 {
            let delay = retry.delay(&err, MAX_BACKOFF);
            assert!((Duration::from_secs(1)..=MAX_BACKOFF).contains(&delay));
            assert!(!retry.is_fast());
        }
    }

    #[test]
    fn only_switch_errors_use_the_shared_deadline() {
        for code in [400, 401, 403, 404, 409, 422, 429, 500, 501, 505] {
            assert!(Retry::default()
                .fast_delay(&ServiceError::HttpStatus(code))
                .is_none());
        }
        assert!(Retry::default()
            .fast_delay(&ServiceError::Transport)
            .is_none());
        let mut retry = Retry::default();
        assert!(retry.fast_delay(&ServiceError::HttpStatus(502)).is_some());
        let deadline = retry.deadline;
        for code in [503, 504] {
            assert!(retry.fast_delay(&ServiceError::HttpStatus(code)).is_some());
            assert_eq!(retry.deadline, deadline);
        }
        retry.deadline = Some(Instant::now() + Duration::from_millis(50));
        assert!(retry.fast_delay(&ServiceError::Disconnected).is_none());
    }

    #[test]
    fn retry_after_is_a_floor_including_http_dates_and_extreme_values() {
        let now = SystemTime::UNIX_EPOCH;
        assert_eq!(
            retry_after("Thu, 01 Jan 1970 00:01:30 GMT", now),
            Some(Duration::from_secs(90))
        );
        assert_eq!(retry_after("bogus", now), None);
        let mut retry = Retry::default();
        for seconds in [90, u64::MAX] {
            let wait = retry_after(&seconds.to_string(), now).unwrap();
            assert_eq!(
                retry.delay(&ServiceError::RetryAfter(429, wait), MAX_BACKOFF),
                Duration::from_secs(seconds)
            );
        }
        assert!(retry.delay(&ServiceError::HttpStatus(429), MAX_BACKOFF) >= Duration::from_secs(1));
    }
}
