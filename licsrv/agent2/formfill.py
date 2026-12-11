"""How a call form is filled from a transcript (the same method as the app's call_form.rs; pure, no model calls here).

Two kinds of question get two kinds of input:
- Detail questions (name, phone, email, address, city, state, ZIP): only where such details are said, the opening of the
  call and the lines around names, numbers and addresses ([`focused`]). Short, so quick, and as accurate as the whole call.
- Whole-call questions (the reason, a summary, yes/no, amounts, steps taken, anything the admin asks): the WHOLE call,
  filler words taken out ([`whole`]). A cut-down transcript is what made the model miss a billing question at 0:43, a TV
  problem at 8:06, an autopay amount at 7:21 and a one-time code at 18:29 in one 33-minute call. A call too long for
  the model is read in parts ([`parts`]) and the answers joined ([`join_parts`]).

Each whole-call answer comes with a quote copied from the transcript, and the quote is checked ([`quote_found`]): a
text answer whose quote is not in the call is dropped (that is how an invented "$100.50" gets caught). A summary needs
no quote and is asked FIRST, so the reason is chosen after the model has summed the call up."""

from __future__ import annotations

import re

FILLERS = {"uh", "um", "uh-huh", "mhm", "mhmm", "mm", "hmm", "mm-hmm", "er", "ah"}
_FILLER_ONLY = FILLERS | {"okay", "ok", "yeah", "alright", "right", "yes", "so"}
DETAIL_TYPES = {"phone", "email", "zip", "state"}
_DETAIL_WORDS = re.compile(r"\b(name|address|street|city|apartment|apt|zip|postal|holder)\b")
_SUMMARY = re.compile(r"\bsummary\b|\bsummar")
FOCUSED_CHARS = 3600
WHOLE_CHARS = 36000  # about 10k tokens: fits a 16k context with the questions and the answers
PART_OVERLAP = 2000
OPENING_S = 75
QUOTE_MIN_RUN = 3
_QUOTE = {"type": ["string", "null"], "maxLength": 200}  # about 25 words: a longer one ran past max_tokens
# A summary with no cap used up max_tokens and cut the JSON off, which lost every other answer of the request.
SUMMARY_MAX = 600
DETAIL_MAX = 200


def kind(f: dict) -> str:
    return str(f.get("type") or "text")


def is_detail(f: dict) -> bool:
    """A question about a detail said at one place in the call (the cut-down transcript is enough)."""
    if kind(f) in DETAIL_TYPES:
        return True
    words = (str(f.get("key", "")).replace("_", " ") + " " + str(f.get("label", ""))).lower()
    return kind(f) == "text" and bool(_DETAIL_WORDS.search(words)) and not _SUMMARY.search(words)


def is_summary(f: dict) -> bool:
    return kind(f) == "text" and bool(_SUMMARY.search((str(f.get("key", "")) + " " + str(f.get("label", ""))).lower()))


def lines_of(segments: list) -> list[tuple[int, str, str]]:
    """(seconds, "Agent"|"Caller", text) in the order they were said."""
    out = []
    for g in segments or []:
        if isinstance(g, dict) and str(g.get("text") or "").strip():
            ms = g.get("start_ms") or 0
            try:
                secs = int(ms) // 1000
            except (TypeError, ValueError):
                secs = 0
            out.append((secs, "Caller" if g.get("speaker") == "caller" else "Agent", " ".join(str(g["text"]).split())))
    out.sort(key=lambda x: x[0])  # lines are saved in the order they were transcribed, not said
    return out


def clean(t: str) -> str:
    return " ".join(w for w in t.split() if w.lower().strip(".,?!") not in FILLERS)


def _filler_only(t: str) -> bool:
    return all(w.lower().strip(".,?!") in _FILLER_ONLY for w in t.split())


def whole(lines: list[tuple[int, str, str]]) -> str:
    """The whole call, one line per turn, fillers out, lines that are only "mhm / okay" dropped."""
    out = []
    for _, side, t in lines:
        t = clean(t)
        if t and not _filler_only(t):
            out.append(f"{side}: {t}")
    return "\n".join(out)


_KEYWORDS = ("name", "address", "street", "road", "drive", "avenue", "lane", "circle", "zip", "city", "state", "phone",
             "number", "email", "e-mail", "gmail", "dot com", "account", "spell", "last name", "apartment")
_DIGIT_WORD = {"zero", "oh", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}


def _has_detail(t: str) -> bool:
    low = t.lower()
    if any(k in low for k in _KEYWORDS) or re.search(r"\d{3}", low) or "[masked]" in low:
        return True
    toks = re.findall(r"[a-z']+", low)
    spoken = any(all(w in _DIGIT_WORD for w in toks[i:i + 3]) for i in range(max(0, len(toks) - 2)))
    spelled = any(all(len(w) == 1 for w in toks[i:i + 3]) for i in range(max(0, len(toks) - 2)))
    return spoken or spelled


def focused(lines: list[tuple[int, str, str]], cap: int = FOCUSED_CHARS) -> str:
    """The opening of the call and the lines around anything that looks like a detail, in call order."""
    keep: set[int] = set()
    for i, (secs, _, t) in enumerate(lines):
        if secs <= OPENING_S:
            keep.add(i)
        if _has_detail(t):
            w = 5 if any(k in t.lower() for k in ("email", "dot com", "@")) else 2
            keep.update(range(max(0, i - 1), min(len(lines), i + w + 1)))
    out, last = [], None
    for i in sorted(keep):
        t = clean(lines[i][2])
        if not t:
            continue
        line = ("...\n" if last is not None and i > last + 1 else "") + f"{lines[i][1]}: {t}"
        if sum(len(x) + 1 for x in out) + len(line) > cap:
            break
        out.append(line)
        last = i
    return "\n".join(out)


def parts(text: str, cap: int = WHOLE_CHARS, overlap: int = PART_OVERLAP) -> list[str]:
    """The whole call in pieces of at most `cap` characters, cut between lines, each starting `overlap` characters
    before the last one ended (a sentence on the cut is in both)."""
    if len(text) <= cap:
        return [text]
    lines, out, cur = text.split("\n"), [], []
    for ln in lines:
        if cur and sum(len(x) + 1 for x in cur) + len(ln) > cap:
            out.append("\n".join(cur))
            back, size = [], 0
            for x in reversed(cur):
                if size + len(x) > overlap:
                    break
                back.insert(0, x)
                size += len(x) + 1
            cur = back
        cur.append(ln)
    if cur:
        out.append("\n".join(cur))
    return out


def _value_schema(f: dict) -> dict:
    if kind(f) == "choice":
        return {"enum": list(f.get("options") or []) + [None]}
    if kind(f) == "multi":
        return {"type": "array", "items": {"enum": list(f.get("options") or [])}}
    return {"type": ["string", "null"], "maxLength": 400}


def _describe(f: dict) -> str:
    d = f"{f['key']}: {f.get('label', '')}. {f.get('description', '')}".strip()
    if f.get("options"):
        d += f" ({'any of' if kind(f) == 'multi' else 'one of'}: {', '.join(f['options'])})"
    return d


def _describe_proof(f: dict) -> str:
    return (f"{f['key']}: {f.get('label', '')}. {f.get('description', '')} Give only \"quote\": the words that show it "
            "happened, or null if the call does not show it.")


SYSTEM_WHOLE = (
    "You answer questions about a phone call between a support agent and a customer, from its transcript. The "
    "transcript is from speech recognition: numbers are written as words and some words are misheard. Reply with JSON "
    "only. For each question give \"quote\": words copied exactly from the transcript (at most 25) that show the answer, "
    "then \"answer\". If the call does not say it, both are null. Never guess: an amount, a number or a code must "
    "appear in your quote. Use the final value when something is corrected later. [masked] marks numbers hidden for "
    "privacy: never guess them. Automated voices (menus, \"AI assistants\") and other companies' staff may be on the "
    "line: the customer is the person the agent is helping, and their details are the ones confirmed or read back, "
    "often late in the call. Write the summary first, from the whole call: what the customer wanted, what happened, how "
    "it ended. A yes/no question is yes if it happened anywhere in the call.")
SYSTEM_DETAILS = (
    "You fill a CRM form from parts of a phone call transcript between a support agent and a customer. Reply with JSON "
    "only. Fill it with the CUSTOMER's details, never the agent's name or the company's numbers. If a value is spelled "
    "out or corrected later in the call, use the final corrected value. [masked] marks numbers hidden for privacy. Use "
    "null for anything not said.")


def ordered(fields: list[dict]) -> list[dict]:
    """Summaries first: the reason and the rest are then chosen with the summary already written."""
    return [f for f in fields if is_summary(f)] + [f for f in fields if not is_summary(f)]


def whole_body(fields: list[dict], text: str, summary: str | None = None) -> dict:
    """The request for whole-call questions: the transcript first (llama-server keeps what it read, so a later question
    about the same call is quick), the questions after it."""
    fields = ordered(fields)
    props = {}
    for f in fields:
        if is_summary(f) or is_detail(f):
            props[f["key"]] = {"type": ["string", "null"], "maxLength": SUMMARY_MAX if is_summary(f) else DETAIL_MAX}
        elif is_yes_no(f):  # only the proof: the answer is "yes" when the quote is found (see finish_whole)
            props[f["key"]] = {"type": "object", "properties": {"quote": _QUOTE},
                               "required": ["quote"], "additionalProperties": False}
        else:
            props[f["key"]] = {"type": "object", "properties": {"quote": _QUOTE, "answer": _value_schema(f)},
                               "required": ["quote", "answer"], "additionalProperties": False}
    about = f"Summary of this call: {summary}\n\n" if summary else ""
    user = "Transcript:\n" + text + "\n\n" + about + "Questions (answer each by its key):\n" + "\n".join(
        _describe_proof(f) if is_yes_no(f) else _describe(f) for f in fields)
    return _body(SYSTEM_WHOLE, user, props, [f["key"] for f in fields], 300 + 120 * len(fields))


def details_body(fields: list[dict], text: str) -> dict:
    props = {f["key"]: _value_schema(f) for f in fields}
    user = "Transcript (parts):\n" + text + "\n\nFields:\n" + "\n".join(_describe(f) for f in fields)
    return _body(SYSTEM_DETAILS, user, props, [f["key"] for f in fields], 100 + 60 * len(fields))


def _body(system: str, user: str, props: dict, keys: list[str], max_tokens: int) -> dict:
    return {
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}], "cache_prompt": True,
        "response_format": {"type": "json_schema", "json_schema": {"name": "form", "schema": {
            "type": "object", "properties": props, "required": keys, "additionalProperties": False}}},
        "temperature": 0, "max_tokens": max_tokens, "chat_template_kwargs": {"enable_thinking": False},
    }


def _words(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+(?:'[a-z]+)?", s.lower().replace("[masked]", " masked "))


def quote_found(quote: str | None, text: str) -> bool:
    """Is the quote really in the transcript? Its longest run of consecutive words must be found there in the same
    order: at least 3 words (a shorter quote does not count). Speech recognition text is lower case without
    punctuation, so only words are compared."""
    q = _words(quote or "")
    if not q:
        return False
    t = _words(text)
    if len(q) < QUOTE_MIN_RUN:
        return False  # "email" or "yes" proves nothing
    need = QUOTE_MIN_RUN
    joined = " " + " ".join(t) + " "
    for size in range(len(q), need - 1, -1):
        for i in range(0, len(q) - size + 1):
            if " " + " ".join(q[i:i + size]) + " " in joined:
                return True
    return _close_to(q, t)


_COMMON = {"the", "a", "an", "to", "of", "and", "or", "is", "it", "i", "you", "that", "for", "on", "in", "your", "my",
           "me", "this", "so", "uh", "um", "yes", "no", "be", "was", "are", "can", "do", "did", "with", "at", "he", "she",
           "they", "we", "agent", "caller", "customer", "sir", "okay", "just", "will", "have", "has", "had", "s"}


def _close_to(q: list[str], t: list[str]) -> bool:
    """A reworded quote ("the agent asked for the date of birth" for "what's your date of birth"): at least 3 of its
    words that carry meaning, and at least 70% of them, are said within a stretch of the call about as long as the
    quote. A 2B model rewords often, and an exact-copy rule made "did the agent ask for the date of birth?" no."""
    key = [w for w in dict.fromkeys(q) if w not in _COMMON and len(w) > 1]
    if len(key) < 3:
        return False
    need = max(3, -(-len(key) * 7 // 10))
    span = len(q) + 10
    want = set(key)
    for i, w in enumerate(t):
        if w in want and len(want & set(t[i:i + span])) >= need:
            return True
    return False


_BARE_VALUE = re.compile(r"\s*(about|around|approx\.?)?\s*[$€£]?\s*\d[\d,]*(\.\d+)?\s*(dollars?|usd|a month|per month|/\s*month|monthly)?[\s.]*", re.I)
_MONEY = re.compile(r"(\$\s?\d[\d,]*(?:\.\d\d)?|\d[\d,]*\.\d\d\b|\d[\d,]*(?=\s*dollars?))", re.I)
_ASKS_AMOUNT = re.compile(r"\b(amount|how much|pays?|paying|paid|price|cost|bill|charged?|fee|balance)\b|\$", re.I)
_NOT_SAID = re.compile(r"^\s*(none|nothing|not mentioned|not said|not stated|no information|n/?a)\b", re.I)


def _numbers_in(s: str) -> set[str]:
    return set(re.findall(r"\d+", spoken_digits((s or "").lower()).replace(",", "")))


def _clean_value(f: dict, v):
    if isinstance(v, str) and v.strip().lower() in ("", "null", "none", "n/a", "not mentioned", "unknown"):
        return None
    if kind(f) == "choice":
        return v if v in (f.get("options") or []) else None
    if kind(f) == "multi":
        # once each, in the order given ("tv" said three times is still one service)
        return list(dict.fromkeys(x for x in v if x in (f.get("options") or []))) if isinstance(v, list) else []
    if v is not None and not isinstance(v, str):
        return str(v)
    return v


def finish_whole(fields: list[dict], answer: dict | None, text: str) -> tuple[dict, dict]:
    """(answers, quotes). A text answer with no quote found in the call is dropped; a list answer keeps its value (a
    reason is a judgement, its quote is only shown). No reply (`None`: cut off or malformed) answers nothing, and a
    yes/no question the reply left out is not sure (None), never "no": a broken reply is not proof that it did not
    happen."""
    out, quotes = {}, {}
    if not isinstance(answer, dict):
        return {f["key"]: ([] if kind(f) == "multi" else None) for f in fields}, {}
    for f in fields:
        if is_yes_no(f) and f["key"] not in answer:
            out[f["key"]] = None
            continue
        raw = answer.get(f["key"])
        if is_summary(f) or is_detail(f):
            v = _clean_value(f, raw if not isinstance(raw, dict) else raw.get("answer"))
            if isinstance(v, str) and not (_facts_said(v, text) if is_summary(f) else _detail_said(f, v, text)):
                v = None  # a name, number, email or place the call never says ("john.doe@gmail.com" in a call with no email)
            out[f["key"]] = v
            continue
        raw = raw if isinstance(raw, dict) else {"quote": None, "answer": raw}
        v, q = _clean_value(f, raw.get("answer")), raw.get("quote")
        found = quote_found(q, text) if isinstance(q, str) else False
        if is_yes_no(f):
            # A 2B model said "no" to a code read out while quoting the line about the code: it finds the proof more
            # reliably than it judges it, so the proof decides.
            v = next((o for o in f["options"] if str(o).lower() == ("yes" if found else "no")), None)
        elif kind(f) == "text" and isinstance(v, str) and (v.strip().lower().strip(".") in ("yes", "no") or _NOT_SAID.match(v)):
            v = None  # "no" is not an answer to "what was tried?", and "None, the agent activated ..." means not said
        elif kind(f) == "text" and isinstance(v, str) and found and not re.search(r"\d", v) and spoken_amount(q) \
                and _ASKS_AMOUNT.search(str(f.get("label", "")) + " " + str(f.get("description", ""))):
            v = spoken_amount(q)  # "The customer reported paying for their TV service." with the amount in the quote
        elif kind(f) == "text" and isinstance(v, str) and found and _BARE_VALUE.fullmatch(v):
            # A bare number must be in its own quote: the model read "two hundred and fourteen ... thirty seven" as
            # 224.37, and gave "100.50" with a quote that had no amount at all. A sentence ("$140.92, due December
            # 14"; "No: $105 a month, then $60 the first month") is kept as written: replacing it with the quote's
            # amount turned an explanation into "100".
            amount = spoken_amount(q)
            if amount:
                v = amount
            elif not set(re.findall(r"\d+", v.replace(",", ""))) <= _numbers_in(q):
                v = None
        elif kind(f) == "text" and isinstance(v, str) and found and len(_MONEY.findall(v)) == 1 and spoken_amount(q):
            # One amount in a sentence must be the quote's: "149.92 due on December 14" for "one hundred and forty
            # dollars and ninety two cents due on december fourteen".
            said, wrote = spoken_amount(q), _MONEY.search(v)
            if wrote[1].replace(",", "").replace("$", "").strip() != said:
                v = v[:wrote.start(1)] + said + v[wrote.end(1):]
        elif kind(f) == "text" and isinstance(v, str) and found and (re.search(r"\d", v) or _AMOUNT.search(v.lower())) \
                and not _has_number(q):
            v = None  # "Customer paid $100.50 by card" with the quote "the customer paid by card today": the amount is made up
        if v not in (None, []) and not found and (kind(f) == "text" or (is_yes_no(f) and str(v).lower() == "yes")):
            v = None  # an answer the call does not show (an invented amount or code, a "yes" with nothing behind it)
        out[f["key"]] = v
        if v not in (None, []) and found:
            quotes[f["key"]] = " ".join(str(q).split())[:200]
    return out, quotes


_ORDINAL = {"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9,
            "tenth": 10, "eleventh": 11, "twelfth": 12}
_STREET_WORDS = {"street", "st", "road", "rd", "drive", "dr", "avenue", "ave", "lane", "ln", "circle", "cir", "court", "ct",
                 "boulevard", "blvd", "way", "place", "pl", "terrace", "trail", "parkway", "pkwy", "highway", "hwy", "apt",
                 "apartment", "unit", "suite", "ste", "number", "no", "mr", "mrs", "ms", "miss", "and", "the", "of"}


def _word_value(w: str) -> int | None:
    """A single number word or ordinal as a number ("fourteen", "fourteenth", "twentieth", "third")."""
    if w in _ORDINAL:
        return _ORDINAL[w]
    base = w[:-4] + "y" if w.endswith("ieth") else (w[:-2] if w.endswith("th") else w)
    for table in (ONES, TEENS, TENS):
        if base in table:
            return table[base]
    return None


def _has_number(q: str | None) -> bool:
    """Does the quote say any number at all (digits, a number word or an ordinal)?"""
    low = (q or "").lower()
    return bool(re.search(r"\d", low)) or any(_word_value(w) is not None or w in ("hundred", "thousand")
                                               for w in re.findall(r"[a-z]+", low) if w != "oh")


def _numbers_said(text: str) -> tuple[set[str], str]:
    """(every number the call says, as digit strings; the call's digits with the gaps inside numbers taken out)."""
    low = (text or "").lower()
    norm = spoken_digits(low)
    nums = set(re.findall(r"\d+", norm.replace(",", "")))
    for w in re.findall(r"[a-z]+", low):
        if _word_value(w) is not None:
            nums.add(str(_word_value(w)))
    for m in re.finditer(rf"\b(?:(?:{_NUMWORD}|thousand)\b(?:\s+and)?\s*)+", re.sub(r"\ba hundred\b", "one hundred", low)):
        n = _number(m[0])
        if n is not None:
            nums.add(str(n))
    for m in _AMOUNT.finditer(re.sub(r"\ba hundred\b", "one hundred", low) + " "):
        a = _amount_of(m)
        if a:
            nums.update(a.split("."))
    return nums, re.sub(r"(?<=\d)[\s.,()-]+(?=\d)", "", norm)


def _word_said(w: str, words: set[str], flat: str) -> bool:
    """One word of an answer is in the call: said as a word, said garbled with more after it ("lopez" in "lopezvana"),
    or spelled out letter by letter ("m m lopez" holds "mmlopez")."""
    return w in words or (len(w) >= 3 and any(x.startswith(w) for x in words)) or (len(w) >= 4 and w in flat)


def _detail_said(f: dict, v: str, text: str) -> bool:
    """Is this detail answer (a name, phone, email, ZIP, state, address) in the call? Each of its numbers and words
    must be said there; a state may be said by name ("florida" for "FL")."""
    low = (text or "").lower()
    words = set(re.findall(r"[a-z]+", low))
    flat = re.sub(r"[^a-z0-9]", "", spoken_digits(low))
    vlow = v.lower().strip()
    if kind(f) == "state" or (vlow.upper() in STATES.values() and len(vlow) == 2):
        name = next((n for n, c in STATES.items() if c == vlow.upper()), vlow)
        return bool(re.search(rf"\b{re.escape(name)}\b", low)) or vlow in words
    _, digits = _numbers_said(text)
    for d in re.findall(r"\d+", re.sub(r"(?<=\d)[\s.()-]+(?=\d)", "", vlow)):
        if d not in digits:
            return False
    for w in re.findall(r"[a-z]+", vlow):
        if w in _STREET_WORDS or len(w) < 2:
            continue
        if not _word_said(w, words, flat):
            return False
    return True


_ACRONYM = re.compile(r"^[A-Z]{2,4}s?$")
_PLAIN = {"agent", "customer", "caller", "internet", "wifi", "wi-fi", "the", "they", "she", "he", "his", "her", "their", "and", "but",
          "then", "after", "before", "when", "while", "also", "both"}


def _facts_said(v: str, text: str) -> bool:
    """Are the facts of a summary in the call? Every number and amount it gives must be said, and every name it gives
    (a capitalised word inside a sentence, an email) must be found in the call. A summary is the model's own words,
    so only these are checked."""
    nums, digits = _numbers_said(text)
    for n in re.findall(r"\d+", re.sub(r"(?<=\d),(?=\d{3})", "", v)):
        if n not in nums and not (len(n) >= 3 and n in digits) and n.lstrip("0") not in nums:
            return False
    low = (text or "").lower()
    words = set(re.findall(r"[a-z]+", low))
    flat = re.sub(r"[^a-z0-9]", "", spoken_digits(low))
    for e in re.findall(r"[\w.+-]+@[\w.-]+", v):
        if not _detail_said({"type": "email"}, e, text):
            return False
    for sentence in re.split(r"(?<=[.!?:;])\s+", v):
        for w in re.findall(r"[A-Za-z][\w'-]*", sentence)[1:]:
            w = re.sub(r"'s$", "", w)
            if not w[:1].isupper() or _ACRONYM.match(w) or w.lower() in _PLAIN:
                continue
            joined = re.sub(r"[^a-z]", "", w.lower())  # "Wi-Fi" is said as "wifi", "e-mail" as "email"
            if "-" in w and len(joined) >= 2 and _word_said(joined, words, flat):
                continue
            if not all(_word_said(x, words, flat) for x in re.findall(r"[a-z]+", w.lower()) if len(x) >= 2):
                return False
    return True


def is_yes_no(f: dict) -> bool:
    return kind(f) == "choice" and bool(f.get("options")) and {str(o).lower() for o in f["options"]} <= {"yes", "no"}


def in_pieces(f: dict) -> bool:
    """Questions read in short pieces of the call ([`PIECE_CHARS`]): yes/no ("was a code read out?") and free text that
    is not a detail or the summary ("what is the customer's TV bill now?", "what was tried?"). Over the whole of a long
    call the small model answered "no" to a code read out at 18:29 and took the NEW price for the existing bill; over a
    few minutes at a time it finds them."""
    return not is_summary(f) and not is_detail(f) and (is_yes_no(f) or kind(f) == "text")


PIECE_CHARS = 7000  # about 5 minutes of conversation
PIECE_OVERLAP = 600


def pieces_body(fields: list[dict], text: str, summary: str | None = None) -> dict:
    return whole_body(fields, text, summary)


# --- Details by rule: what patterns find without the model ---------------------------------------------------------
# The model took the first read-back of an address ("orlando florida three two eight zero one") and missed the
# customer's correction a minute later ("it's winter park ... three two seven eight nine"). Patterns read the whole
# call and the LAST mention wins, because that is where customers correct themselves.

ONES = {w: i for i, w in enumerate("zero one two three four five six seven eight nine".split())}
ONES["oh"] = 0
TEENS = {w: 10 + i for i, w in enumerate("ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split())}
TENS = {w: 10 * (i + 2) for i, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split())}
_NUMWORD = "|".join(sorted(list(ONES) + list(TEENS) + list(TENS) + ["hundred", "double", "triple"], key=len, reverse=True))
_NUM_RUN = re.compile(rf"\b(?:(?:{_NUMWORD})\b[\s,-]*){{2,}}", re.I)

STATES = {
    "alabama": "AL", "alaska": "AK", "arizona": "AZ", "arkansas": "AR", "california": "CA", "colorado": "CO",
    "connecticut": "CT", "delaware": "DE", "florida": "FL", "georgia": "GA", "hawaii": "HI", "idaho": "ID",
    "illinois": "IL", "indiana": "IN", "iowa": "IA", "kansas": "KS", "kentucky": "KY", "louisiana": "LA",
    "maine": "ME", "maryland": "MD", "massachusetts": "MA", "michigan": "MI", "minnesota": "MN",
    "mississippi": "MS", "missouri": "MO", "montana": "MT", "nebraska": "NE", "nevada": "NV",
    "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY", "north carolina": "NC",
    "north dakota": "ND", "ohio": "OH", "oklahoma": "OK", "oregon": "OR", "pennsylvania": "PA",
    "rhode island": "RI", "south carolina": "SC", "south dakota": "SD", "tennessee": "TN", "texas": "TX",
    "utah": "UT", "vermont": "VT", "virginia": "VA", "washington": "WA", "west virginia": "WV",
    "wisconsin": "WI", "wyoming": "WY",
}
_STATE_RE = "|".join(sorted(STATES, key=len, reverse=True))
_STREET_END = (r"street|st|road|rd|drive|dr|avenue|ave|lane|ln|circle|cir|court|ct|boulevard|blvd|way|place|pl|terrace|"
               r"trail|parkway|pkwy|highway|hwy|loop|path|row|square|crescent")
_NOT_CITY = {"number", "apartment", "apt", "unit", "suite", "in", "is", "its", "it's", "and", "the", "at", "of", "from",
             "to", "on", "my", "your", "address", "city", "not", "yes", "so", "okay", "uh", "um"}
_NOT_A_NAME = re.compile(r"\b(assistant|automated|representative|department|ai|bot|agent)\b", re.I)


def spoken_digits(text: str) -> str:
    """Runs of 2+ number words become digits ("three two seven eight nine" -> "32789", "double five" -> "55");
    everything else is left as it was."""
    return _NUM_RUN.sub(lambda m: _words_to_digits(m[0]) + (" " if m[0][-1:].isspace() else ""), text)


def _words_to_digits(run_text: str) -> str:
    toks = re.findall(r"[a-z]+", run_text.lower())
    out: list[str] = []
    run: list[str] = []
    i = 0

    def flush():
        if run:
            out.append("".join(run))
            run.clear()

    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t in ("double", "triple") and nxt in ONES:
            run.append(str(ONES[nxt]) * (2 if t == "double" else 3))
            i += 2
        elif t in TENS:
            if nxt in ONES and ONES[nxt] > 0 and nxt != "oh":
                run.append(str(TENS[t] + ONES[nxt]))
                i += 2
            else:
                run.append(str(TENS[t]))
                i += 1
        elif t in TEENS:
            run.append(str(TEENS[t]))
            i += 1
        elif t in ONES:
            if nxt == "hundred":
                after = toks[i + 2] if i + 2 < len(toks) else ""
                run.append(str(ONES[t]) + ("" if after in ONES or after in TENS else "00"))
                i += 2
            else:
                run.append(str(ONES[t]))
                i += 1
        else:
            flush()
            out.append(t)
            i += 1
    flush()
    return " ".join(out)


_AMOUNT = re.compile(
    rf"\$\s?(\d[\d,]*(?:\.\d\d)?)|(\d[\d,]*(?:\.\d\d)?)\s*(?:dollars?|bucks)|"
    rf"((?:(?:{_NUMWORD}|thousand|and)\s+)+)(?:dollars?|bucks)(?:\s+and\s+((?:(?:{_NUMWORD})\s+)+)cents?)?", re.I)


def _number(words: str) -> int | None:
    total = cur = 0
    seen = False
    for t in re.findall(r"[a-z]+", words.lower()):
        if t in ONES:
            cur += ONES[t]
        elif t in TEENS:
            cur += TEENS[t]
        elif t in TENS:
            cur += TENS[t]
        elif t == "hundred":
            cur = max(cur, 1) * 100
        elif t == "thousand":
            total += max(cur, 1) * 1000
            cur = 0
        else:
            continue
        seen = True
    return total + cur if seen else None


def spoken_amount(text: str | None) -> str | None:
    """The first money amount in the text, as digits: "two hundred and fourteen dollars and thirty seven cents" ->
    "214.37", "$105" -> "105"."""
    m = _AMOUNT.search(re.sub(r"\ba hundred\b", "one hundred", (text or "").lower()) + " ")
    return _amount_of(m) if m else None


def _amount_of(m) -> str | None:
    if m[1] or m[2]:
        return (m[1] or m[2]).replace(",", "")
    dollars, cents = _number(m[3]), _number(m[4] or "")
    if dollars is None:
        return None
    return f"{dollars}.{cents:02d}" if cents else str(dollars)


def detail_rules(lines: list[tuple[int, str, str]]) -> dict:
    """{"phone", "email", "zip", "state", "city", "street"}: whichever the call says, the last mention of each."""
    out: dict = {}
    norm = "\n".join(spoken_digits(clean(t).lower()) for _, _, t in lines)
    at_dot = re.sub(r"\s+at\s+", "@", re.sub(r"\s+dot\s+", ".", norm))
    emails = re.findall(r"[\w.+-]+@[\w-]+(?:\.(?:com|net|org|edu|gov|us|co|io|info|biz)\b)", at_dot)
    if emails:
        out["email"] = emails[-1]
    best = None
    for m in re.finditer(r"(?<!\d)(?:1[\s.-]?)?(\d{3})[\s.-]?(\d{3})[\s.-]?(\d{4})(?!\d)", norm):
        num = "".join(m.groups())
        before = norm[max(0, m.start() - 90): m.start()]
        score = -5 if num[:3] in ("800", "833", "844", "855", "866", "877", "888") else 0  # the company's line
        if re.search(r"my (direct|line|extension)|direct line|extension", before):
            score -= 4  # the agent's own number
        if re.search(r"call ?back|phone number|reach you|contact number|best number|on the account|telephone", before):
            score += 2
        if best is None or score >= best[0]:
            best = (score, num)
    if best and best[0] > -3:
        out["phone"] = best[1]
    zips = [(m.start(1), m[1]) for m in re.finditer(r"zip(?: code)?\D{0,30}?(\d{5})(?!\d)", norm)]
    for m in re.finditer(rf"\b({_STATE_RE})\s+(\d{{5}})(?!\d)", norm):
        zips.append((m.start(2), m[2]))
        words = [w for w in re.findall(r"[a-z']+|\d+", norm[max(0, m.start() - 40): m.start()].split("\n")[-1])][-2:]
        while words and (words[0] in _NOT_CITY or words[0].isdigit()):
            words.pop(0)
        if words and all(w not in _NOT_CITY and not w.isdigit() for w in words):
            out["city"] = (m.start(), " ".join(words).title())
        out["state"] = (m.start(), STATES[m[1]])
    if zips:
        out["zip"] = max(zips)[1]
    if "state" in out:
        out["_clear"] = {"state"}  # said with its ZIP
    else:  # a state word alone only near an address ("georgia" is also a name)
        found = [(m.start(), STATES[m[1]]) for m in re.finditer(rf"\b({_STATE_RE})\b", norm) if _near_address(norm, m)]
        if found:
            out["state"] = found[-1]
    for k in ("city", "state"):
        if k in out:
            out[k] = out[k][1]
    for m in re.finditer(rf"(?<!\d)(\d{{1,6}})\s+((?:[a-z]+\s+){{0,3}}?)({_STREET_END})\b", norm):
        if m[3] not in _STRONG_STREET and not _near_address(norm, m):
            continue  # "23 times on the way" is not an address
        street = f"{m[1]} {m[2]}{m[3]}".title()
        unit = re.match(r"\W*(?:apartment|apt|unit|suite|number|#)\s*(\d+[a-z]?)\b", norm[m.end(): m.end() + 60])
        out["street"] = street + (f" Apt {unit[1].upper()}" if unit else "")
    name = spelled_name(lines)
    if name:
        out["name"] = name
    return out


_ADDRESS_NEAR = re.compile(r"\b(address|street|live|living|located|apartment|apt|unit|zip|city|state|moving|move|reside|"
                           r"county|service location)\b|(?<!\d)\d{5}(?!\d)")
_STRONG_STREET = {"street", "road", "drive", "avenue", "ave", "lane", "boulevard", "blvd"}


def _near_address(norm: str, m) -> bool:
    """Are address words (or a ZIP) said around this match, on its line or the lines next to it (not counting the
    match itself)?"""
    return bool(_ADDRESS_NEAR.search(norm[max(0, m.start() - 100): m.start()]) or _ADDRESS_NEAR.search(norm[m.end(): m.end() + 100]))


_ABOUT_EMAIL = re.compile(r"e-?mail|gmail|yahoo|hotmail|outlook|\bdot com\b|@")


def spelled_name(lines: list[tuple[int, str, str]]) -> str | None:
    """The customer's name as spelled out letter by letter ("m a r i a ... last name l o p e z" -> "Maria Lopez"),
    the last time the caller spells it near the word "name" (not an email). Speech recognition garbles names ("maria lopezvana") but
    spelled letters come through; a stray letter after the name ("m a r i a x u s") is trimmed to a word said in
    the call ("maria")."""
    texts = [clean(t).lower() for _, _, t in lines]
    vocab = {w for t in texts for w in re.findall(r"[a-z]{3,}", t)}
    found = None
    for i, t in enumerate(texts):
        if lines[i][1] != "Caller":
            continue  # the agent spelling their own name ("my name is s n e g a") is not the customer's
        around = t + " " + (texts[i - 1] if i else "")
        if not re.search(r"\b(name|spell)", around) or _ABOUT_EMAIL.search(around):
            continue  # an email spelled out is not a name
        toks = re.findall(r"[a-z']+", t)
        runs, cur = [], []
        for w in toks + [""]:
            if len(w) == 1:
                cur.append(w)
                continue
            if len(cur) >= 3:
                runs.append("".join(cur))
            cur = []
        parts = []
        for r in runs:
            word = max((w for w in vocab if r.startswith(w)), key=len, default=None)
            parts.append(word if word else r)
        if parts and all(len(p) <= 15 for p in parts):
            found = " ".join(p.title() for p in parts[:2])
    return found


def _rule_key(f: dict) -> str | None:
    if kind(f) in ("phone", "email", "zip", "state"):
        return kind(f)
    words = (str(f.get("key", "")).replace("_", " ") + " " + str(f.get("label", ""))).lower()
    if kind(f) == "text" and re.search(r"\b(first|given) ?name\b", words):
        return "first_name"
    if kind(f) == "text" and re.search(r"\b(last ?name|surname|family name)\b", words):
        return "last_name"
    if kind(f) == "text" and re.search(r"\b(caller|customer)\b", words) and "name" in words:
        return "name"  # the caller's name; never the account holder's or the agent's
    if kind(f) != "text" or "email" in words or "name" in words:
        return None
    if re.search(r"\bcity\b", words):
        return "city"
    if re.search(r"\b(street|address)\b", words):
        return "street"
    return None


def _same_thing(k: str, mine: str, rule: str) -> bool:
    """Is the rule's value a correction of the model's (the same name or address, said better), not another one?"""
    a, b = re.findall(r"[a-z0-9]+", mine.lower()), re.findall(r"[a-z0-9]+", rule.lower())
    if k == "street":
        return bool(a and b and a[0] == b[0])  # the same house number
    return any(x[:3] == y[:3] for x in a for y in b if len(x) >= 3 and len(y) >= 3)


def apply_rules(fields: list[dict], answers: dict, rules: dict, text: str | None = None) -> dict:
    """The rules' values over the model's for the details they cover; a name answer that is really a place or an
    automated voice ("Winter Parks", "the company's ai assistant") is dropped. With the call's `text`, a name, state or
    street the model gave that the call does say is kept over a rule that found a different one (another person, a
    name that is also a state), unless the rule is a correction of it or (a state) was said with the ZIP."""
    out = dict(answers)
    rules = dict(rules)
    clear = rules.pop("_clear", set())
    if rules.get("name"):  # "Maria Lopez" -> first "Maria", last "Lopez"
        first, _, last = rules["name"].partition(" ")
        rules["first_name"], rules["last_name"] = first, last or None
    place = set()
    for k in ("city", "street"):
        place.update(w for w in re.findall(r"[a-z]+", str(rules.get(k) or "").lower()) if len(w) > 2)
    for f in fields:
        k = _rule_key(f)
        mine = str(out.get(f["key"]) or "").lower().replace(" ", "")
        if k == "email" and rules.get(k) and mine.endswith(rules[k]) and mine != rules[k]:
            pass  # the model put spelled-out letters in front ("m m lopez at example" -> mmlopez@example.com); patterns can't
        elif k and rules.get(k):
            given = out.get(f["key"])
            if text is not None and k in ("name", "first_name", "last_name", "state", "street") and k not in clear \
                    and isinstance(given, str) and given.strip() and _detail_said(f, given, text) \
                    and (k == "state" or not _same_thing(k, given, str(rules[k]))):
                pass  # the model's answer is in the call and the rule found something else: the model's stays
            else:
                out[f["key"]] = rules[k]
        words = (str(f.get("key", "")) + " " + str(f.get("label", ""))).lower()
        v = out.get(f["key"])
        if kind(f) == "text" and isinstance(v, str) and re.search(r"name|holder", words):
            vw = set(re.findall(r"[a-z]+", v.lower()))
            if _NOT_A_NAME.search(v) or vw & place or re.search(rf"\b({_STATE_RE})\b", v.lower()):
                out[f["key"]] = None
    return out


def finish_details(fields: list[dict], answer: dict) -> dict:
    return {f["key"]: _clean_value(f, answer.get(f["key"])) for f in fields}


_YES = {"yes", "y", "true"}


def join_parts(fields: list[dict], answers: list[tuple[dict, dict]]) -> tuple[dict, dict]:
    """One answer per question from the answers of each part of a long call: yes beats no (it happened somewhere in the
    call), lists are joined, summaries are put one after the other, otherwise the first part that answered wins."""
    out, quotes = {}, {}
    for f in fields:
        k = f["key"]
        vals = [(a.get(k), q.get(k)) for a, q in answers]
        given = [(v, q) for v, q in vals if v not in (None, [])]
        if is_summary(f):
            out[k] = " ".join(v for v, _ in given if isinstance(v, str)) or None
        elif kind(f) == "multi":
            out[k] = list(dict.fromkeys(x for v, _ in given for x in v))
        elif kind(f) == "choice" and any(str(v).lower() in _YES for v, _ in given):
            v, q = next((v, q) for v, q in given if str(v).lower() in _YES)
            out[k] = v
            if q:
                quotes[k] = q
        else:
            out[k] = given[0][0] if given else None
            if given and given[0][1]:
                quotes[k] = given[0][1]
    return out, quotes
