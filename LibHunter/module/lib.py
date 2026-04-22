# 构建库对象
import csv
import datetime
import hashlib
import json
import os
import re

from androguard.core.analysis.analysis import Analysis, MethodAnalysis, MethodClassAnalysis, DVMBasicBlock
from androguard.core.bytecodes.dvm import DalvikVMFormat, EncodedMethod
from androguard.decompiler.dad.dataflow import build_def_use
from androguard.decompiler.dad.decompile import DvMethod
from androguard.decompiler.dad.graph import construct
from androguard.decompiler.dad.instruction import AssignExpression, InvokeRangeInstruction, Param
from androguard.util import read
from util import valid_method_name, instruction_size_map

filter_record_limit = 10
abstract_method_weight = 3
LIB_PICKLE_SCHEMA_VERSION = 3
LIB_SECOND_LAYER_SCHEMA_VERSION = 1
LIB_THIRD_LAYER_SCHEMA_VERSION = 3


def _get_method_full_name(method: EncodedMethod) -> str:
    """兼容不同 androguard 版本的 EncodedMethod 命名接口。"""
    full_name = getattr(method, "full_name", None)
    if full_name:
        return full_name
    try:
        return f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
    except Exception:
        return str(method)


def _extract_invoke_api_token(raw_line: str) -> str:
    if not raw_line:
        return ""
    invoke_info = raw_line[raw_line.find("L"):] if "L" in raw_line else raw_line
    normalized = (
        invoke_info.replace("->", ".")
        .replace("/", ".")
        .replace(";", ".")
        .replace("(", ".")
        .replace(")", ".")
        .replace("$", ".")
        .lower()
    )
    parts = [p for p in re.findall(r"[a-z0-9_]+", normalized) if p]
    if len(parts) < 2:
        return ""
    if parts[0].startswith("l") and len(parts[0]) > 1:
        head = parts[0][1:]
        if head in {"java", "javax", "android", "kotlin", "org", "com", "dalvik"}:
            parts[0] = head
    return ".".join(parts[:4])


def _class_module_key(class_name: str) -> str:
    tokens = [t for t in str(class_name or "").split(".") if t]
    if len(tokens) <= 1:
        return str(class_name or "")
    if len(tokens) == 2:
        return ".".join(tokens[:-1])
    return ".".join(tokens[:-1])


def _class_fingerprint(class_info) -> str:
    payload = {}
    if len(class_info) == 2:
        payload = {
            "type": "interface",
            "methods": tuple(sorted(str(x) for x in (class_info[0] or []))),
            "desc": str(class_info[1] or ""),
        }
    else:
        method_dict = class_info[4] if len(class_info) > 4 and isinstance(class_info[4], dict) else {}
        method_sig = []
        for method_name, method_info in method_dict.items():
            opcodes = method_info[1] if len(method_info) > 1 and isinstance(method_info[1], (list, tuple)) else []
            strs = method_info[2] if len(method_info) > 2 and isinstance(method_info[2], (list, tuple)) else []
            method_sig.append(
                (
                    str(method_name),
                    int(method_info[3]) if len(method_info) > 3 else 0,
                    hashlib.sha1("|".join(str(x) for x in opcodes).encode("utf-8")).hexdigest(),
                    hashlib.sha1("|".join(str(x) for x in strs).encode("utf-8")).hexdigest(),
                    str(method_info[4]) if len(method_info) > 4 else "",
                )
            )
        payload = {
            "type": "concrete",
            "class_weight": int(class_info[2]) if len(class_info) > 2 else 0,
            "methods": tuple(sorted(method_sig)),
            "class_patterns": tuple(sorted(str(x) for x in (class_info[5] if len(class_info) > 5 else []))),
            "field_sigs": tuple(sorted(str(x) for x in (class_info[6] if len(class_info) > 6 else []))),
            "desc": str(class_info[7]) if len(class_info) > 7 else "",
        }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


class ThirdLib(object):

    def __init__(self, lib_path, logger):
        self.LOGGER = logger
        self.schema_version = LIB_PICKLE_SCHEMA_VERSION
        self.lib_name = None
        self.lib_package_name = None

        self.lib_opcode_num = int()
        self.classes_dict = dict()
        self.external_api_tokens = set()
        self.nodes_dict = dict()
        self.anchor_summary = {}
        self.safe_summary = {}
        self.second_layer_schema_version = LIB_SECOND_LAYER_SCHEMA_VERSION
        self.second_layer_summary = {}
        self.second_layer_static_meta = {}
        self.third_layer_schema_version = LIB_THIRD_LAYER_SCHEMA_VERSION
        self.third_layer_summary = {}
        self.libloom_profile_meta = {}
        self.lib_method_num = int()
        # self.invoke_other_methodes = set()  
        self.interface_lib = True
        self.android_jars = self.read_android_jars()
        self.condition_jump_ins = [
            'if-eq',  # == Jump if equal to a specific value
            'if-ne',  # != Jump if not equal to a specific value
            'if-lt',  # < Jump if less than a specific value
            'if-ge',  # >= Jump if greater than or equal to a specific value
            'if-gt',  # > Jump if greater than a specific value
            'if-le',  # <= Jump if less than or equal to a specific value
            'if-eqz',  # ==0 Jump if equal to zero
            'if-nez',  # !=0 Jump if not equal to zero
            'if-ltz',  # <0 Jump if less than zero
            'if-gez',  # >=0 Jump if greater than or equal to zero
            'if-gtz',  # >0 Jump if greater than zero
            'if-lez'  # <=0 Jump if less than or equal to zero
        ]
        self.half_condition_jump_ins = [
            'if-eq',  # == Jump if equal to a specific value
            'if-lt',  # < Jump if less than a specific value
            'if-le',  # <= Jump if less than or equal to a specific value
            'if-eqz',  # ==0 Jump if equal to zero
            'if-ltz',  # <0 Jump if less than zero
            'if-lez'  # <=0 Jump if less than or equal to zero
        ]

        # Parse the dex1 file corresponding to lib when initializing the ThirdLib object.
        self.LOGGER.debug("Starting to parse %s ...", os.path.basename(lib_path))
        self._parse_lib(lib_path)
        self.LOGGER.debug("%s parsing complete", os.path.basename(lib_path))
        self._build_safe_summary()
        self._build_second_layer_summary()
        self._build_third_layer_summary()

    def _build_safe_summary(self):
        class_weights = {}
        total = 0
        interface_weight = 0
        concrete_weight = 0
        for class_name, class_info in self.classes_dict.items():
            weight = 0
            if len(class_info) == 2:
                weight = len(class_info[0]) * abstract_method_weight
                interface_weight += weight
            elif len(class_info) > 2:
                weight = int(class_info[2])
                concrete_weight += weight
            class_weights[class_name] = int(weight)
            total += int(weight)

        ordered = sorted(class_weights.items(), key=lambda x: (-x[1], x[0]))
        top = ordered[:24]
        self.safe_summary = {
            "schema_version": LIB_PICKLE_SCHEMA_VERSION,
            "second_layer_schema_version": LIB_SECOND_LAYER_SCHEMA_VERSION,
            "class_weights": class_weights,
            "total_weight": int(total),
            "interface_weight": int(interface_weight),
            "concrete_weight": int(concrete_weight),
            "top_weight_classes": [name for name, _ in top],
            "libloom_profile_meta": dict(self.libloom_profile_meta),
        }

    def _build_second_layer_summary(self):
        interface_classes = 0
        concrete_classes = 0
        class_weights = {}
        class_modules = {}
        module_weights = {}
        class_fingerprints = {}
        for class_name, class_info in self.classes_dict.items():
            if len(class_info) == 2:
                interface_classes += 1
                class_weights[class_name] = int(len(class_info[0]) * abstract_method_weight)
            elif len(class_info) > 2:
                concrete_classes += 1
                class_weights[class_name] = int(class_info[2])
            class_fingerprints[class_name] = _class_fingerprint(class_info)
            module_key = _class_module_key(class_name)
            class_modules[class_name] = module_key
            module_weights[module_key] = int(module_weights.get(module_key, 0)) + int(class_weights.get(class_name, 0))
        ordered_classes = sorted(class_weights.items(), key=lambda x: (-x[1], x[0]))
        ordered_modules = sorted(module_weights.items(), key=lambda x: (-x[1], x[0]))
        self.second_layer_summary = {
            "schema_version": LIB_SECOND_LAYER_SCHEMA_VERSION,
            "total_classes": int(len(self.classes_dict)),
            "interface_classes": int(interface_classes),
            "concrete_classes": int(concrete_classes),
            "class_weights": class_weights,
            "class_fingerprints": class_fingerprints,
            "class_modules": class_modules,
            "module_weights": module_weights,
            "anchor_classes": [name for name, _ in ordered_classes[:24]],
            "anchor_modules": [name for name, _ in ordered_modules[:12]],
        }
        self.second_layer_static_meta = {
            "schema_version": LIB_SECOND_LAYER_SCHEMA_VERSION,
            "class_count": int(len(self.classes_dict)),
            "anchor_class_count": int(min(24, len(ordered_classes))),
            "anchor_module_count": int(min(12, len(ordered_modules))),
        }

    def _build_third_layer_summary(self):
        class_proto_sketch = {}
        for class_name, class_info in (self.classes_dict or {}).items():
            if len(class_info) == 2:
                class_proto_sketch[class_name] = {
                    "interface": True,
                    "method_count": int(len(class_info[0]) if isinstance(class_info[0], (list, tuple)) else 0),
                    "field_count": 0,
                }
            else:
                method_count = 0
                field_count = 0
                if len(class_info) > 4 and isinstance(class_info[4], dict):
                    method_count = len(class_info[4])
                if len(class_info) > 6 and isinstance(class_info[6], (list, tuple)):
                    field_count = len(class_info[6])
                class_proto_sketch[class_name] = {
                    "interface": False,
                    "method_count": int(method_count),
                    "field_count": int(field_count),
                }
        self.third_layer_summary = {
            "schema_version": LIB_THIRD_LAYER_SCHEMA_VERSION,
            "class_proto_sketch": class_proto_sketch,
            "sad_only": True,
            "family_shared": {
                "shared_graph_ready": False,
                "shared_node_count": int(len(class_proto_sketch)),
                "version_delta_ready": False,
            },
        }

    def read_android_jars(self):
        clz = []
        import os as _os
        _libs_dir = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'libs')
        _jar_txt = _os.environ.get("LH_ANDROID_JAR_TXT", _os.path.join(_libs_dir, 'androidJar.txt'))
        if not _os.path.exists(_jar_txt):
            self.LOGGER.warning(
                "androidJar list not found: %s ; fallback to empty android class set.",
                _jar_txt,
            )
            return clz
        with open(_jar_txt, encoding="utf-8") as f:
            for line in f.readlines():
                clz.append(line.strip())
        return clz

    def analysis_callee_arguments_wapper(self, dex_obj, analysis_obj):
        callsites_arguments = {}
        for cls in dex_obj.get_classes():
            for method in cls.get_methods():
                if method.code_off == 0:
                    continue
                mx: MethodAnalysis = analysis_obj.get_method(method)
                dv_method: DvMethod = DvMethod(mx)
                try:
                    graph = construct(dv_method.start_block, dv_method.var_to_name, dv_method.exceptions)
                    use_defs, _ = build_def_use(graph, dv_method.lparams)
                except Exception as e:
                    method_full_name = _get_method_full_name(method)
                    self.LOGGER.error(
                        'Raise an Error in method {}: {}, Skip it'.format(method_full_name, e)
                    )
                    continue
                self.analysis_callee_arguments(graph, use_defs, callsites_arguments)
        return callsites_arguments

    def analysis_callee_arguments(self, graph, use_defs, callsites_arguments):
        """
        Analyze the arguments of the callee method in the graph
        """

        for index, stmt in graph.loc_to_ins.items():
            if isinstance(stmt, AssignExpression):
                if stmt.is_call():
                    rhs = stmt.get_rhs()
                    if isinstance(rhs, InvokeRangeInstruction):
                        continue

                    # if rhs.cls.startswith('java'):
                    #     continue
                    if '.' not in rhs.cls:
                        continue
                    callee = '{}.{}({}){}'.format(rhs.cls, rhs.name, ''.join(rhs.ptype), rhs.rtype)

                    for var in rhs.args:
                        var_index = rhs.args.index(var)
                        defs = use_defs[(var, index)]
                        if len(defs) != 1:
                            continue
                        def_index = defs[0]
                        if def_index < 0:
                            # this is a param, set NAC
                            if callee not in callsites_arguments:
                                args = ['ud'] * len(rhs.args)
                                args[var_index] = 'NAC'
                                callsites_arguments[callee] = args
                            else:
                                old_values = callsites_arguments[callee]
                                old_values[var_index] = 'NAC'
                                callsites_arguments[callee] = old_values
                            continue

                        def_stmt = graph.loc_to_ins[def_index]
                        def_stmt_rhs = def_stmt.get_rhs()
                        if type(def_stmt_rhs) is list:
                            continue
                        if not isinstance(def_stmt_rhs, Param):

                            # print("VAR_{}={} in callee {}".format(var,def_stmt_rhs.__str__(), rhs))

                            value = def_stmt_rhs.__str__()
                            if callee not in callsites_arguments:
                                args = ['ud'] * len(rhs.args)
                                if def_stmt_rhs.is_const():
                                    args[var_index] = value
                                else:
                                    args[var_index] = 'NAC'
                                callsites_arguments[callee] = args

                            else:
                                old_values = callsites_arguments[callee]
                                if def_stmt_rhs.is_const():
                                    if old_values[var_index] == 'ud':
                                        old_values[var_index] = value
                                    elif old_values[var_index] != value:
                                        old_values[var_index] = 'NAC'
                                else:
                                    old_values[var_index] = 'NAC'
                                callsites_arguments[callee] = old_values

    def _parse_lib(self, lib_path):
        time_start = datetime.datetime.now()
        try:
            dex_obj = DalvikVMFormat(read(lib_path))
        except ValueError as e:
            print("lib_path: ", lib_path)
            print(e)
            return
        analysis_obj: Analysis = Analysis(dex_obj)
        analysis_obj.create_xref()
        callsites_arguments = self.analysis_callee_arguments_wapper(dex_obj, analysis_obj)
        time_end = datetime.datetime.now()
        decompile_time = time_end - time_start
        self.LOGGER.debug("Decompile complete, time: %d", decompile_time.seconds)

        self.lib_name = os.path.basename(lib_path)
        self.lib_package_name = self._get_lib_name()

        invoke_methodes = set()

        time_start = datetime.datetime.now()
        for cls in dex_obj.get_classes():

            class_name = cls.get_name().replace("/", ".")[1:-1]

            class_name_short = class_name[class_name.rfind(".") + 1:]
            if class_name_short.startswith("R$"):
                continue

            class_info_list = []
            method_num = 0  # Record the number of methods in the class that are involved in the match
            class_opcode_num = 0  # Record the number of opcodes involved in matching in each class
            class_filter = {}  # Library filters that temporarily record information about each class in a library and merge it into a library filter.
            class_method_md5_list = []
            class_method_info_dict = {}
            class_method_sigs = []
            class_field_sigs = []
            class_desc = ''

            # Get and record the following information about the library class in the Bloom filter: is it an interface, is it an abstract class, is it an enum class, is it a static class, is it a final class, exists a non-Object parent class
            super_class_name = cls.get_superclassname()

            if super_class_name.startswith("Ljava/"):
                class_desc += super_class_name
            elif super_class_name in self.android_jars:
                class_desc += super_class_name
            elif super_class_name != "":
                class_desc += "Other"

            # the interface class can be removed due to optimization
            interface_class_names = cls.get_interfaces()
            for interface_class_name in interface_class_names:
                if interface_class_name.startswith("Ljava/"):
                    class_desc += '(' + interface_class_name + ')?'
                elif interface_class_name in self.android_jars:
                    class_desc += '(' + interface_class_name + ')?'
                else:
                    class_desc += "(Other)?"
            class_desc_pattern = re.compile('^' + class_desc + '$')

            class_access_flags = cls.get_access_flags_string()

            # if class_access_flags == "0x0" or class_access_flags.find("public") != -1:
            #     class_desc += "public "
            # if class_access_flags.find("static") != -1:
            #     class_desc += "static "
            # if class_access_flags.find("final") != -1:
            #     class_desc += "final "
            # if class_access_flags.find("private") != -1:
            #     class_desc += "private "

            JAVA_BASIC_TYPR_DICT = {"B": 4, "S": 5, "I": 6, "J": 7, "F": 8, "D": 9, "Z": 10, "C": 11}
            JAVA_BASIC_TYPR_ARR_DICT = {"[B": 13, "[S": 14, "[I": 15, "[J": 16, "[F": 17, "[D": 18, "[Z": 19, "[C": 20}
            RETURN_JAVA_BASIC_TYPR_DICT = {"B": 4, "S": 5, "I": 6, "J": 7, "F": 8, "D": 9, "Z": 10, "C": 11, "V": 12}

            for EncodedField_obj in cls.get_fields():

                field_access_flag = EncodedField_obj.get_access_flags_string()
                if 'synthetic' in field_access_flag:
                    continue
                field_des = EncodedField_obj.get_descriptor()
                my_field_des = ''

                if field_access_flag.find("static") != -1:
                    my_field_des += "static "

                if field_des.startswith("Ljava/"):
                    my_field_des += field_des[0:field_des.rfind("/")]
                elif field_des in self.android_jars:
                    my_field_des += field_des[0:field_des.rfind("/")]
                elif field_des in JAVA_BASIC_TYPR_DICT:
                    my_field_des += field_des
                elif field_des.startswith("[Ljava/"):
                    my_field_des += "[Ljava/"
                elif field_des in JAVA_BASIC_TYPR_ARR_DICT:
                    my_field_des += field_des
                elif field_des.startswith("["):
                    my_field_des += "Array"
                else:
                    my_field_des += "Other"

                class_field_sigs.append(my_field_des)

            for method in cls.get_methods():
                method_full_name = _get_method_full_name(method)

                if method_full_name.find("<init>") != -1 or method_full_name.find("<clinit>") != -1:
                    continue
                # 忽略编译器隐式生成的函数
                method_name_only = method.get_name()
                if (method_name_only.startswith("access$") or  # 内部类访问方法
                        method_name_only.startswith("$") or  # Lambda表达式生成的方法
                        method_name_only.find("$") != -1 and method_name_only.find("lambda$") != -1 or  # Lambda方法
                        method_name_only.startswith(
                            "valueOf") and "enum" in cls.get_access_flags_string() or  # 枚举valueOf方法
                        method_name_only == "values" and "enum" in cls.get_access_flags_string() or  # 枚举values方法
                        method_name_only.find("$switch$") != -1 or  # switch语句优化生成的方法
                        method_name_only.startswith("bridge$") or  # 桥接方法
                        method_name_only.find("$serialVersionUID") != -1):  # 序列化相关
                    continue

                method_name = valid_method_name(method_full_name)

                method_descriptor = ""
                method_return_sig = ""
                second_method_descriptor = ""

                method_info = method.get_descriptor()
                method_return_value = method_info[method_info.rfind(")") + 1:]

                if method_return_value.startswith("Ljava/lang/Object"):
                    method_return_sig = "Ljava/lang/Object/"
                elif method_return_value.startswith("Ljava/lang/String"):
                    method_return_sig = "Ljava/lang/String/"
                elif method_return_value.startswith("Ljava/"):
                    # method_return_sig = method_return_value[0:method_return_value.rfind("/")]
                    method_return_sig = "Ljava/"
                elif method_return_value in self.android_jars:
                    method_return_sig = method_return_value[0:method_return_value.rfind("/")]
                elif method_return_value in RETURN_JAVA_BASIC_TYPR_DICT:
                    method_return_sig = method_return_value
                elif method_return_value.startswith("[Ljava/"):
                    method_return_sig = "\\[Ljava/"
                elif method_return_value in JAVA_BASIC_TYPR_ARR_DICT:
                    method_return_sig = "\\" + method_return_value
                elif method_return_value.startswith("["):
                    method_return_sig = "Array"
                else:
                    method_return_sig = "X"

                if class_access_flags.find("interface") != -1 or class_access_flags.find("abstract") != -1:
                    method_return_sig = '{(' + method_return_sig + ')}'
                else:
                    method_return_sig = '{(' + method_return_sig + '|V)}'

                method_descriptor = method_return_sig + method_descriptor

                method_access_flags = method.get_access_flags_string()

                if method_access_flags.find("synchronized") != -1:
                    method_descriptor = "({synchronized})?" + method_descriptor

                if method_full_name.find("<init>") != -1:
                    method_descriptor = "{<init>}" + method_descriptor

                method_param_info = method_info[method_info.find("(") + 1:method_info.find(")")]
                param_split = method_param_info.split(" ")
                param_len = len(param_split)
                if method_param_info == '':
                    param_len = 0
                parameter_isused_list = self.find_unused_param(method_param_info, method, analysis_obj, param_len,
                                                               super_class_name)
                parameter_isconstant_list = callsites_arguments.get(method_name, [])
                can_parameter_remove = self.union(parameter_isused_list, parameter_isconstant_list, param_len)
                # can_parameter_remove is a dictionary, key is the position of the parameter, value is whether it can be removed, true means it can be removed, false means it can't be removed

                method_param_info = method_info[method_info.find("(") + 1:method_info.find(")")]
                if method_param_info != "":
                    require_check_for_second_sig = True
                    for i in range(param_len):
                        parm = param_split[i]
                        if parm.startswith("Ljava/"):
                            append = "{Ljava/}"
                            if parm != 'Ljava/lang/String;':
                                require_check_for_second_sig = False
                        elif parm in self.android_jars:
                            append = "{" + parm + "}"
                            require_check_for_second_sig = False
                        elif parm in ["B", "S", "I", "J", "F", "D", "Z", "C"]:
                            append = "{" + parm + "}"
                            if parm != 'I':
                                require_check_for_second_sig = False
                        elif parm.startswith("["):
                            append = "{Array}"
                            require_check_for_second_sig = False
                        else:
                            append = "{X}"
                            require_check_for_second_sig = False

                        if can_parameter_remove[i]:
                            method_descriptor += '(' + append + ')?'
                        else:
                            method_descriptor += append

                    # Parameters are only int and string, and there are cases where int comes before string, the new signature will be rearranged so that string comes after int.
                    if require_check_for_second_sig:
                        has_int_before_string = any(
                            param_split[i] == "Ljava/lang/String;" and param_split[i + 1] == "I" for i in
                            range(param_len - 1))
                        if has_int_before_string:
                            for i in range(param_len):
                                parm = param_split[i]
                                if parm == "I":
                                    append = "{I}"
                                    if can_parameter_remove[i]:
                                        second_method_descriptor += '(' + append + ')?'
                                    else:
                                        second_method_descriptor += append
                            for i in range(param_len):
                                parm = param_split[i]
                                if parm == "Ljava/lang/String;":
                                    append = "{Ljava/}"
                                    if can_parameter_remove[i]:
                                        second_method_descriptor += '(' + append + ')?'
                                    else:
                                        second_method_descriptor += append
                        second_method_descriptor = method_return_sig + second_method_descriptor

                # print("method_descriptor: ", method_descriptor)
                if '$' in method_descriptor:
                    method_descriptor = method_descriptor.replace('$', '\\$')

                class_method_sigs.append(re.compile('^' + method_descriptor + '$'))
                if second_method_descriptor != '':
                    if '$' in second_method_descriptor:
                        second_method_descriptor = second_method_descriptor.replace('$', '\\$')
                    class_method_sigs.append(re.compile('^' + second_method_descriptor + '$'))

                method_info_list = []
                if method_full_name.startswith("Ljava"):
                    continue

                # bytecode_buff = get_bytecodes_method(dex_obj, analysis_obj, method)
                # method_opcodes = self._get_method_info(bytecode_buff, method_name, invoke_methodes)
                mx: MethodAnalysis = analysis_obj.get_method(method)
                # print(method.name)

                method_opcodes, method_strings, method_size = self.my_get_method_opcodes(mx, method_name,
                                                                                         invoke_methodes)

                # if method_opcodes == "" or len(method_opcodes.split(" ")) > max_opcode_len:
                #     continue

                if len(method_opcodes) == 0 or len(method_opcodes) > 3000:
                    continue

                method_num += 1
                method_opcode_num = len(method_opcodes)
                class_opcode_num += method_opcode_num

                methodmd5 = hashlib.md5()
                methodmd5.update(' '.join(map(str, method_opcodes)).encode("utf-8"))
                method_md5_value = methodmd5.hexdigest()

                class_method_md5_list.append(method_md5_value)

                method_info_list.append(method_md5_value)
                method_info_list.append(method_opcodes)
                method_info_list.append(method_strings)
                method_info_list.append(method_opcode_num)
                method_info_list.append(method_descriptor)
                method_analysis: MethodClassAnalysis = analysis_obj.get_method_analysis(method)
                if method_analysis:
                    method_info_list.append((len(method_analysis.get_xref_from()), method_size))
                if second_method_descriptor != '' and second_method_descriptor != method_return_sig:
                    method_info_list.append(re.compile(second_method_descriptor))

                class_method_info_dict[method_name] = method_info_list

            # After analyzing all the methods in the class, consider the case where the current class is an interface or an abstract class
            if (class_access_flags.find("interface") != -1 or class_access_flags.find("abstract") != -1):
                class_info_list.append(class_method_sigs)
                class_info_list.append(class_desc_pattern)
                self.classes_dict[cls.get_name().replace("/", ".")[1:-1]] = class_info_list
                # Methods in interfaces or abstract classes are also counted in lib_method_num, lib_opcode_num
                self.lib_method_num += len(cls.get_methods())
                self.lib_opcode_num += (len(cls.get_methods()) * abstract_method_weight)
                continue

            if len(class_method_info_dict) == 0:
                continue

            self.interface_lib = False

            self.lib_opcode_num += class_opcode_num

            class_method_md5_list.sort()
            class_md5 = ""
            for method_md5 in class_method_md5_list:
                class_md5 += method_md5

            classmd5 = hashlib.md5()
            classmd5.update(class_md5.encode("utf-8"))
            class_md5_value = classmd5.hexdigest()

            class_info_list.append(class_md5_value)
            class_info_list.append(method_num)
            class_info_list.append(class_opcode_num)
            class_info_list.append(class_filter)
            class_info_list.append(class_method_info_dict)
            class_info_list.append(class_method_sigs)
            class_info_list.append(class_field_sigs)
            class_info_list.append(class_desc_pattern)
            self.classes_dict[cls.get_name().replace("/", ".")[1:-1]] = class_info_list

            self.lib_method_num += method_num

        time_end = datetime.datetime.now()
        extract_info_time = time_end - time_start
        self.LOGGER.debug("Parsing library completed, time: %d", extract_info_time.seconds)

    def _get_lib_name(self):
        lib = self.lib_name
        lib_name_version = lib[:lib.rfind("-")]
        return lib_name_version

    def my_get_method_opcodes(self, mx: MethodAnalysis, method_name: str,
                              invoke_methodes: set):
        strings = []
        method_size = 0
        instructions = []
        cur_instructions = []
        num = 1
        queue = []
        visited = set()
        try:
            if len(mx.basic_blocks.bb) > 0:
                first_block: DVMBasicBlock = mx.basic_blocks.get_basic_block_pos(0)
                queue.append(first_block)
                if len(mx.exceptions.gets()) > 0:
                    for exception in mx.exceptions.gets():
                        for exc in exception.exceptions:
                            queue.append(exc[2])
            else:
                return instructions, strings, -1
        except Exception as e:
            print(e)
            return instructions, strings, -1

        while queue:
            block = queue.pop(0)
            if block in visited:
                continue
            visited.add(block)

            for ins in block.get_instructions():
                name = ins.get_name()
                ins_size = instruction_size_map.get(name)
                if ins_size:
                    method_size += ins_size
                instructions.append(ins.get_op_value())
                cur_instructions.append(ins.get_op_value())
                if name.startswith("invoke"):
                    line = ins.get_output()
                    api_token = _extract_invoke_api_token(line)
                    if api_token:
                        self.external_api_tokens.add(api_token)
                    invoke_info = line[line.find("L"):]
                    method_info = invoke_info.replace("->", " ").replace("(", " (")

                    if method_info.startswith("Ljava"):
                        continue

                    node_info = [cur_instructions]
                    invoke_method_valid_name = valid_method_name(method_info)
                    invoke_methodes.add(invoke_method_valid_name)
                    node_info.append(invoke_method_valid_name)
                    self.nodes_dict[method_name + "_" + str(num)] = node_info
                    num += 1
                    cur_instructions = []
                elif name == "const-string":
                    raw_string = ins.get_raw_string()
                    if raw_string != "":
                        strings.append(raw_string)

            last_ins = list(block.get_instructions())[-1]
            if last_ins.get_name() in self.condition_jump_ins and len(block.get_next()) == 2:
                blocks = block.get_next()
                false_target = block.get_end()
                true_branch = None
                false_branch = None
                if false_target == blocks[0][2].get_start():
                    true_branch = blocks[1][2]
                    false_branch = blocks[0][2]
                elif false_target == blocks[1][2].get_start():
                    true_branch = blocks[0][2]
                    false_branch = blocks[1][2]
                else:
                    Exception("Invalid jump target offset")

                if last_ins.get_name() in self.half_condition_jump_ins:
                    queue.append(true_branch)
                    queue.append(false_branch)
                else:
                    queue.append(false_branch)
                    queue.append(true_branch)

            else:
                # If the last instruction is not a conditional jump, add all subblocks to the queue
                for child in block.get_next():
                    queue.append(child[2])

        node_info = [cur_instructions, []]
        self.nodes_dict[method_name + "_" + str(num)] = node_info
        return instructions, strings, method_size

    def _add_class_filter(self, class_filter, index):
        index_num = class_filter.get(index, 0)
        count = index_num + 1
        if count > filter_record_limit:
            count = filter_record_limit
        class_filter[index] = count

    def find_unused_param(self, method_param_info, method, analysis_obj, param_len, super_class_name):
        if param_len == 0:
            return []
        if super_class_name != "Ljava/lang/Object;" and \
                (super_class_name.startswith('Ljava/') or super_class_name in self.android_jars):
            return [False] * param_len
        parameter_dict = dict()
        parameter_noexist = [True] * param_len
        if method.code == None:
            return parameter_noexist
        parameter_num = method.code.get_registers_size()
        start_num = parameter_num - len(method_param_info.split(" "))
        for i in range(param_len):
            parameter_dict['v' + str(start_num)] = i
            start_num += 1
        mx = analysis_obj.get_method(method)
        basic_blocks = mx.basic_blocks.gets()
        idx = 0
        for bb in basic_blocks:
            for ins in bb.get_instructions():
                ops = ins.get_output().split(" ")
                for op in ops:
                    op = op.strip(",")
                    if op in parameter_dict:
                        parameter_noexist[parameter_dict[op]] = False
            # idx += ins.get_length()
        return parameter_noexist

    def union(self, list1, list2, param_num):
        if list2 == []:
            return list1
        result = {}
        if param_num == 0:
            return result
        for i in range(param_num):
            if list1[i] == True or list2[i].startswith("CST"):
                result[i] = True
            else:
                result[i] = False

        return result
