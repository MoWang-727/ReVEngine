"""
Agents package — 9 个专业化逆向分析 Agent
"""
from .scanner import BinaryScanner
from .decompiler import Decompiler
from .struct_inferrer import StructInferrer
from .resource_extractor import ResourceExtractor
from .format_doc_gen import FormatDocGen
from .mod_architect import ModArchitect
from .code_injector import CodeInjector
from .validator import Validator
