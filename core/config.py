"""
ReVEngine 配置管理
"""
import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional


class Config:
    """配置管理器"""
    
    def __init__(self, config_path: str = None):
        self._config_path = config_path or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "config", "config.yaml"
        )
        self._data: Dict[str, Any] = self._load_defaults()
        if os.path.exists(self._config_path):
            self._load_file()
    
    def _load_defaults(self) -> Dict[str, Any]:
        return {
            "server": {"host": "0.0.0.0", "port": 8001},
            "pipeline": {
                "max_parallel_agents": 4,
                "agent_timeout_seconds": 600,
                "enable_knowledge_cache": True,
                "output_dir": "/data/revengine/output",
            },
            "engines": {
                "supported": ["unreal_engine", "re_engine", "godot", "unity", "source_2"],
            },
            "knowledge_graph": {
                "storage_path": "/data/revengine/data/knowledge_graph.json",
                "max_cache_entries": 1000,
            },
            "logging": {"level": "INFO", "format": "%(asctime)s [%(name)s] %(levelname)s: %(message)s"},
        }
    
    def _load_file(self):
        try:
            with open(self._config_path, 'r') as f:
                file_data = yaml.safe_load(f)
                if file_data:
                    self._deep_update(self._data, file_data)
        except Exception:
            pass
    
    def _deep_update(self, base: dict, update: dict):
        for key, value in update.items():
            if isinstance(value, dict) and key in base:
                self._deep_update(base[key], value)
            else:
                base[key] = value
    
    def get(self, *keys, default=None):
        data = self._data
        for key in keys:
            if isinstance(data, dict):
                data = data.get(key)
            else:
                return default
        return data if data is not None else default
    
    def set(self, *keys, value):
        data = self._data
        for key in keys[:-1]:
            if key not in data:
                data[key] = {}
            data = data[key]
        data[keys[-1]] = value
    
    def save(self):
        os.makedirs(os.path.dirname(self._config_path), exist_ok=True)
        with open(self._config_path, 'w') as f:
            yaml.dump(self._data, f, default_flow_style=False)


# 全局配置
config = Config()
