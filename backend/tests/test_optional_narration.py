import builtins

from app.services import llm_provider, narration_service


def test_missing_llama_keeps_deterministic_narration_available(monkeypatch, tmp_path):
    # A present model reaches the optional dependency import path.
    model = tmp_path / "model.gguf"
    model.touch()
    monkeypatch.setattr(llm_provider, "get_llm_model_path", lambda: model)
    monkeypatch.setattr(llm_provider, "_llm", None)
    original_import = builtins.__import__

    def without_llama(name, *args, **kwargs):
        if name == "llama_cpp":
            raise ModuleNotFoundError("No module named 'llama_cpp'")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_llama)
    result = narration_service.generate_flow_narration(
        {"flow_index": 0, "predicted_class": "Benign"}, {}
    )

    assert result["available"] is False
    assert result["provider"] == "deterministic_fallback"
    assert result["fallback_used"] is True
    assert result["text"]
