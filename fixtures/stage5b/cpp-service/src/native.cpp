#include <jni.h>
#include <node_api.h>

extern "C" int add_numbers(int a, int b) { return a + b; }

extern "C" {
  __declspec(dllexport) void process_buffer(const unsigned char* data, unsigned long length);
}

JNIEXPORT jint JNICALL Java_com_example_Native_compute(JNIEnv* env, jobject self, jint x) { return x; }

napi_value Init(napi_env env, napi_value exports) { return exports; }
NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
