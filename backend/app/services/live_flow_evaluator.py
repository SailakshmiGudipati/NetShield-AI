import logging
import threading

from app import database
from app.config import settings
from app.repositories import live_flow_evaluator_repo

logger = logging.getLogger("netshield.live_flow_evaluator")
POLL_INTERVAL_SECONDS = 5


def evaluate_once(stop_event=None, batch_admission_lock=None):
    conn = database.get_connection()
    try:
        with conn:
            capture_ids = live_flow_evaluator_repo.list_evaluable_captures(conn)
    finally:
        database.put_connection(conn)

    results = []
    for capture_id in capture_ids:
        if batch_admission_lock is None:
            if stop_event is not None and stop_event.is_set():
                break
            result = _evaluate_capture(capture_id)
            if result is not None:
                results.append(result)
            continue

        with batch_admission_lock:
            if stop_event is not None and stop_event.is_set():
                break
            result = _evaluate_capture(capture_id)
            if result is not None:
                results.append(result)
    return results


def _evaluate_capture(capture_id):
    conn = database.get_connection()
    try:
        return live_flow_evaluator_repo.evaluate_capture(conn, capture_id)
    except Exception:
        logger.exception(
            "Live-flow evaluation failed for capture %s; transaction will retry",
            capture_id,
        )
        return None
    finally:
        database.put_connection(conn)


class LiveFlowEvaluator:
    def __init__(self):
        self._stop_event = threading.Event()
        self._batch_admission_lock = threading.Lock()
        self._thread_lock = threading.Lock()
        self._thread = None

    def start(self):
        if not settings.MODULE5_LIVE_EVALUATOR_ENABLED:
            logger.info("Module 5 live-flow evaluator is disabled by configuration")
            return
        with self._thread_lock:
            if self._stop_event.is_set():
                return
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(
                target=self._run,
                name="netshield-module5-live-flow-evaluator",
                daemon=True,
            )
            self._thread.start()

    def _run(self):
        while True:
            with self._batch_admission_lock:
                if self._stop_event.is_set():
                    return
            try:
                evaluate_once(
                    self._stop_event,
                    self._batch_admission_lock,
                )
            except Exception:
                logger.exception("Live-flow evaluator polling failed")
            if self._stop_event.wait(POLL_INTERVAL_SECONDS):
                return

    def shutdown(self):
        self._stop_event.set()
        with self._thread_lock:
            thread = self._thread
        if thread is None:
            return
        thread.join()
        with self._thread_lock:
            if self._thread is thread:
                self._thread = None


live_flow_evaluator = LiveFlowEvaluator()
