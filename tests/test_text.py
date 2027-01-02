"""要存的文字可能是别的插件给的：它们各有一份同样写法的 Words，不是同一个类。"""
import json
import re

from eavekit import i18n

from eavekit_security import Security


class Words(i18n.Text):
    def to(self, lang):
        return self.words.get(lang, str(self))


def theirs():
    out = Words("存好了")
    out.words = {"en": "Saved"}
    return out


def ours():
    out = i18n.Words("存好了")
    out.words = {"en": "Saved"}
    return out


def test_words_of_another_plugin():
    for one in (ours(), theirs()):
        assert i18n.again("存好了", i18n.told(one)).to("en") == "Saved"


def test_join_words_of_another_plugin():
    assert i18n.join([ours(), theirs(), "x"], "，").to("en") == "Saved，Saved，x"


def test_choices_have_names():
    """每个选项都有两种语言的名称，中英文不混在一起。"""
    some = [s for s in Security.settings if s.choices]
    assert some
    for s in some:
        assert list(s.labels) == list(s.choices)
        for said in map(i18n.told, s.labels.values()):
            assert said is None or not re.search("[一-鿿]", json.loads(said)["en"])
