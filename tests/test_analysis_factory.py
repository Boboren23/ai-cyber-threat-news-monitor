"""Tests for analyzer selection and fail-fast configuration behaviour."""

from dataclasses import replace

import pytest

from ai_analyzer import AIAnalysisError, RuleBasedAnalyzer, build_analyzer


def test_factory_falls_back_to_local_without_api_key(settings) -> None:
    analyzer = build_analyzer(replace(settings, ai_mode="auto", openai_api_key=None))
    assert isinstance(analyzer, RuleBasedAnalyzer)


def test_factory_remote_mode_requires_api_key(settings) -> None:
    with pytest.raises(AIAnalysisError):
        build_analyzer(replace(settings, ai_mode="remote", openai_api_key=None))
