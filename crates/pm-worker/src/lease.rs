use pm_verifier_contract::ClaimedVerificationJob;
use std::time::{Duration, Instant};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    Lost,
    Unconfirmed,
    Confirmed,
}
pub struct Lease {
    job: ClaimedVerificationJob,
    deadline: Instant,
    state: State,
}
impl Lease {
    pub fn new(job: ClaimedVerificationJob, ttl: Duration) -> Self {
        Self {
            job,
            deadline: Instant::now() + ttl,
            state: State::Running,
        }
    }
    pub fn job(&self) -> &ClaimedVerificationJob {
        &self.job
    }
    pub fn state(&mut self) -> State {
        if self.state == State::Running && Instant::now() >= self.deadline {
            self.state = State::Lost
        }
        self.state
    }
    pub fn renewed(&mut self, expiry: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.deadline = Instant::now() + Duration::from_secs(expiry.saturating_sub(now));
    }
    pub fn confirm(&mut self) {
        self.state = State::Confirmed
    }
    pub fn mark_unconfirmed(&mut self) {
        self.state = State::Unconfirmed
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_fences_lease() {
        let job = ClaimedVerificationJob {
            job_id: "j".into(),
            worker_id: "w".into(),
            lease_epoch: 1,
            ..Default::default()
        };
        let mut lease = Lease::new(job, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(3));
        assert_eq!(lease.state(), State::Lost);
    }
}
