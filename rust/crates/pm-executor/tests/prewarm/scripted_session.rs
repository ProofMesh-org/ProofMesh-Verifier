type MockReply = Result<VerifyResponse, SessionError>;

struct ScriptedSession {
    banner: ReadyBanner,
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    seen_sources: Arc<Mutex<Vec<String>>>,
    terminated: Arc<AtomicUsize>,
}

impl PrewarmSession for ScriptedSession {
    fn ready_banner(&self) -> &ReadyBanner {
        &self.banner
    }

    fn execute(
        &mut self,
        req: &VerifyRequest,
        _deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<VerifyResponse, SessionError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Cancelled);
        }
        self.seen_sources.lock().unwrap().push(req.source.clone());
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(SessionError::Broken("no scripted reply left".into())));
        reply.map(|mut r| {
            if r.request_id == 0 {
                r.request_id = req.request_id;
            }
            r
        })
    }

    fn terminate(&mut self) {
        self.terminated.fetch_add(1, Ordering::SeqCst);
    }
}

struct ScriptedFactory {
    banners: Mutex<VecDeque<Result<ReadyBanner, SessionError>>>,
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    seen_sources: Arc<Mutex<Vec<String>>>,
    spawns: Arc<AtomicUsize>,
    terminated: Arc<AtomicUsize>,
}

impl SessionFactory for ScriptedFactory {
    fn spawn(
        &self,
        _spec: &SpawnSpec<'_>,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn PrewarmSession>, SessionError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Cancelled);
        }
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let banner = self
            .banners
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(SessionError::Broken("no scripted banner".into())))?;
        Ok(Box::new(ScriptedSession {
            banner,
            replies: Arc::clone(&self.replies),
            seen_sources: Arc::clone(&self.seen_sources),
            terminated: Arc::clone(&self.terminated),
        }))
    }
}
