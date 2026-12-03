"""What every AI model client shares: the answer, and the errors the explain loop acts on.

Two clients (gemini.py, groq.py) raise these, so the loop can move to the backup model without
knowing which one failed:

  QuotaReached   HTTP 429: the free quota for now is used up; stop calling this model this run.
  ModelMissing   HTTP 404: the model name is wrong or the model was withdrawn; calling it again
                 cannot help (before 1.2 this counted as "busy" and the run waited for nothing).
  ModelError     anything else that failed for good (busy after retries, bad answer, network).

Messages never hold a key or the answer text.
"""

from __future__ import annotations

from dataclasses import dataclass


class ModelError(RuntimeError):
    """A model call failed for good."""


class QuotaReached(ModelError):
    """HTTP 429: stop using this model for this run; the queue continues next run."""


class ModelMissing(ModelError):
    """HTTP 404: this model cannot be called with this key."""


@dataclass(frozen=True)
class Answer:
    text: str
    model: str
    input_tokens: int | None
    output_tokens: int | None
    provider: str = "gemini"
    remaining_requests: int | None = None   # what the provider says is left (Groq sends it, Gemini does not)
    remaining_tokens: int | None = None
