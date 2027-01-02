"""要存的文字可能是别的插件给的：它们各有一份同样写法的 Words，不是同一个类。"""
from eavekit import i18n

from eavekit_security import text as text


class Words(i18n.Text):
    def to(self, lang):
        return self.words.get(lang, str(self))


def theirs():
    out = Words("存好了")
    out.words = {"en": "Saved"}
    return out


def ours():
    out = text.Words("存好了")
    out.words = {"en": "Saved"}
    return out


def test_words_of_another_plugin():
    for one in (ours(), theirs()):
        assert text.again("存好了", text.told(one)).to("en") == "Saved"


def test_join_words_of_another_plugin():
    assert text.join([ours(), theirs(), "x"], "，").to("en") == "Saved，Saved，x"
