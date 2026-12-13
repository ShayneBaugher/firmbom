// firmbom YARA rules, lane 20: IoT: edge runtimes, scripting and on-device ML
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l20_arm_nn {
  meta:
    id = "yara:fb_l20_arm_nn"
    name = "arm-nn"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Failed to assign a backend to each layer" ascii
    $s2 = "Failed to apply the backend-specific optimizations" ascii
    $s3 = "./src/armnn/layers/ActivationLayer.cpp" ascii
    $s4 = "ArmNNProfilingServiceInitialiser" ascii
    $s5 = "./src/armnn/Graph.hpp" ascii
  condition:
    3 of them
}


rule fb_l20_circuitpython {
  meta:
    id = "yara:fb_l20_circuitpython"
    name = "circuitpython"
    license = "MIT"
    origin = "open-source"
    version = "Adafruit CircuitPython (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) on [0-9]{4}-[0-9]{2}-[0-9]{2}"
  strings:
    $v  = /Adafruit CircuitPython [0-9]+\.[0-9]+\.[0-9]+ on [0-9]{4}-[0-9]{2}-[0-9]{2}/
    $s1 = "SD cards mounted at /sd will hide this file from Python. SD cards are not visible via USB CIRCUITPY." ascii
    $s2 = "CIRCUITPY_PYSTACK_SIZE" ascii
    $s3 = "CIRCUITPY_HEAP_START_SIZE" ascii
    $s4 = "CircuitPython Mass Storage" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l20_elk {
  meta:
    id = "yara:fb_l20_elk"
    name = "elk"
    license = "LicenseRef-Elk"
    origin = "open-source"
  strings:
    $s1 = "ELK_LOADPATH" ascii
    $s2 = "elk:load-lib" ascii
    $s3 = "initscheme.scm" ascii
    $s4 = "[Garbage collecting... " ascii
    $s5 = "/usr/share/elk" ascii
  condition:
    3 of them
}


rule fb_l20_executorch {
  meta:
    id = "yara:fb_l20_executorch"
    name = "executorch"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Unsupported ExecuTorch dtype" ascii
    $s2 = "ExecuTorch result data is not allocated" ascii
    $s3 = "ExecuTorch inputs must have a dense, non-overlapping layout" ascii
    $s4 = "Buffer is too large for ExecuTorch" ascii
    $s5 = "ExecuTorchResult supports only CPU and CUDA outputs" ascii
    $s6 = "Failed to get metadata for method %s" ascii
  condition:
    3 of them
}


rule fb_l20_ncnn {
  meta:
    id = "yara:fb_l20_ncnn"
    name = "ncnn"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "NCNN_VULKAN_DRIVER" ascii
    $s2 = "id < NCNN_MAX_PARAM_COUNT failed (id=%d, NCNN_MAX_PARAM_COUNT=%d)" ascii
    $s3 = "overwrite existing custom layer type %s" ascii
    $s4 = "Gemm weight block quantization is not supported by Vulkan" ascii
    $s5 = "Convolution int8 1d input is not supported, please replace this layer with InnerProduct" ascii
    $s6 = "NCNN_int8_arithmetic" ascii
  condition:
    3 of them
}


rule fb_l20_onnxruntime {
  meta:
    id = "yara:fb_l20_onnxruntime"
    name = "onnxruntime"
    license = "MIT"
    origin = "open-source"
    cpe = "cpe:2.3:a:microsoft:onnxruntime"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+ORT Build Info"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00\x00ORT Build Info: build type=Release/
    $s1 = "onnxruntime_run_profile" ascii
    $s2 = "./onnxruntime/core/session/onnxruntime_c_api.cc" ascii
    $s3 = "Current ORT Version is: %s" ascii
    $s4 = "OrtSessionOptionsAppendExecutionProvider_Dnnl: Failed to load shared library" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l20_openvino {
  meta:
    id = "yara:fb_l20_openvino"
    name = "openvino"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "cpe:2.3:a:intel:openvino"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-[0-9]+-[0-9a-f]+-releases/"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[0-9a-f]{8,}-releases\/[0-9]+\/[0-9]+\.[0-9]+/
    $s1 = "OpenVINO Runtime Plugin was not initialized." ascii
    $s2 = "OpenVINO error: unsupported element type: " ascii
    $s3 = "OpenVINO Extensions to support this case." ascii
    $s4 = "Failed to create plugin for device " ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l20_tensorflow_lite {
  meta:
    id = "yara:fb_l20_tensorflow_lite"
    name = "tensorflow-lite"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Encountered unresolved custom op: %s." ascii
    $s2 = "Restored original execution plan after delegate application failure." ascii
    $s3 = "Failed to apply the default TensorFlow Lite delegate indexed at %zu." ascii
    $s4 = "BroadcastTo only supports 1-8D tensor." ascii
    $s5 = "/tensorflow/tensorflow/lite/core/subgraph.cc" ascii
    $s6 = "Invalid tflite type code %d" ascii
  condition:
    3 of them
}


rule fb_l20_tflite_micro {
  meta:
    id = "yara:fb_l20_tflite_micro"
    name = "tflite-micro"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "TFLM doesn't support strings, resource variables, or variants as outputs." ascii
    $s2 = "TFLM failed to allocate tensors" ascii
    $s3 = "TFLM cannot convert model data from Python object to char *" ascii
    $s4 = "TFLM could not register custom op via " ascii
    $s5 = "[RecordingMicroAllocator] Arena allocation total %d bytes" ascii
    $s6 = "bazel-out/k8-opt/bin/python/tflite_micro/_runtime.so" ascii
  condition:
    3 of them
}


rule fb_l20_wamr {
  meta:
    id = "yara:fb_l20_wasm_micro_runtime"
    name = "wasm-micro-runtime"
    license = "Apache-2.0 WITH LLVM-exception"
    origin = "open-source"
  strings:
    $s1 = "please recompile with -DWAMR_BUILD_LINUX_PERF=1" ascii
    $s2 = "WAMRC_LLC_COMPILER [%s] not found, fallback " ascii
    $s3 = "AOT module load failed: relocation truncated to fit %s failed. Try using wamrc with --size-level=1 or 0 option." ascii
    $s4 = "/home/runner/work/wasm-micro-runtime/wasm-micro-runtime/core/iwasm/aot/aot_intrinsic.c" ascii
  condition:
    3 of them
}


rule fb_l20_wasmtime {
  meta:
    id = "yara:fb_l20_wasmtime"
    name = "wasmtime"
    license = "Apache-2.0 WITH LLVM-exception"
    origin = "open-source"
    cpe = "cpe:2.3:a:bytecodealliance:wasmtime"
    version = "version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /version: [0-9]+\.[0-9]+\.[0-9]+\x0a\x0aThis is a bug in Wasmtime/
    $s1 = "This is a bug in Wasmtime that was not thought to be reachable." ascii
    $s2 = "into WebAssembly guests to prevent their execution. The Wasmtime project would" ascii
    $s4 = "issue please reach out to the Wasmtime team via its security policy" ascii
  condition:
    $v and 2 of ($s*)
}

