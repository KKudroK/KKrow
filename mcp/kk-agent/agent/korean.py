"""Korean particles chosen from the word, instead of '을(를)' / '이(가)'."""
from __future__ import annotations

import re

# How the last character of a Latin name or number is usually read aloud:
# these end in a final consonant (받침); other letters and digits do not.
_FINAL_LATIN = set("lmnr")
_FINAL_DIGITS = set("013678")


def has_final(word: str) -> bool | None:
    """True if the word, as read aloud, ends in a final consonant; None if unknown."""
    text = re.sub(r"\([^)]*\)\s*$", "", str(word)).strip()  # '분석 결과(run)' → '분석 결과'
    text = re.sub(r"[\s'\"’”)\]…·.,]+$", "", text)
    if not text:
        return None
    last = text[-1]
    if "가" <= last <= "힣":
        return (ord(last) - 0xAC00) % 28 != 0
    lower = last.lower()
    if lower.isdigit():
        return lower in _FINAL_DIGITS
    if "a" <= lower <= "z":
        return lower in _FINAL_LATIN
    return None


def josa(word: str, with_final: str, without_final: str) -> str:
    """word + the right particle: josa('파드', '을', '를') == '파드를'.

    '로/으로' follows ㄹ like a vowel: josa('서울', '으로', '로') == '서울로'."""
    final = has_final(word)
    if final is None:
        return f"{word}{with_final}({without_final})"
    if with_final == "으로" and final:
        last = re.sub(r"[\s'\"’”)\]…·.,]+$", "", re.sub(r"\([^)]*\)\s*$", "", str(word)).strip())[-1:]
        if "가" <= last <= "힣" and (ord(last) - 0xAC00) % 28 == 8:  # ㄹ
            final = False
    return f"{word}{with_final if final else without_final}"
