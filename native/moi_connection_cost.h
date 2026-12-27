#pragma once
// One advisory snapshot on a worker. Missing policy is never interpreted
// as unlimited access. Codes correspond to the three cost/perform results.
enum { COST_UNKNOWN, COST_METERED, COST_UNMETERED };

#ifdef __ANDROID__
#include <jni.h>
static int query_cost(void) {
    JNIEnv *env = SDL_GetAndroidJNIEnv();
    if (!env) return COST_UNKNOWN;
    if ((*env)->PushLocalFrame(env, 10) < 0) {
        (*env)->ExceptionClear(env);
        return COST_UNKNOWN;
    }
    int result = COST_UNKNOWN;
    jobject context = SDL_GetAndroidActivity();
    if (!context) goto done;
    jclass cls = (*env)->GetObjectClass(env, context);
    if (!cls) goto done;
    jmethodID service = (*env)->GetMethodID(env, cls, "getSystemService",
                                               "(Ljava/lang/String;)Ljava/lang/Object;");
    if (!service) goto done;
    jstring name = (*env)->NewStringUTF(env, "connectivity");
    if (!name) goto done;
    jobject manager = (*env)->CallObjectMethod(env, context, service, name);
    if ((*env)->ExceptionCheck(env) || !manager) goto done;
    cls = (*env)->GetObjectClass(env, manager);
    if (!cls) goto done;
    jmethodID active = (*env)->GetMethodID(env, cls, "getActiveNetwork", "()Landroid/net/Network;");
    if (!active) goto done;
    jobject network = (*env)->CallObjectMethod(env, manager, active);
    if ((*env)->ExceptionCheck(env) || !network) goto done;
    jmethodID metered = (*env)->GetMethodID(env, cls, "isActiveNetworkMetered", "()Z");
    if (!metered) goto done;
    result = (*env)->CallBooleanMethod(env, manager, metered) ? COST_METERED : COST_UNMETERED;
done:
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = COST_UNKNOWN;
    }
    (*env)->PopLocalFrame(env, NULL);
    return result;
}
#elif defined(_WIN32)
#include <objbase.h>
#include <netlistmgr.h>
static int query_cost(void) {
    HRESULT init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) return COST_UNKNOWN;
    INetworkCostManager *manager = NULL;
    int result = COST_UNKNOWN;
    if (SUCCEEDED(CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL,
                                   &IID_INetworkCostManager, (void **)&manager))) {
        DWORD flags = 0;
        if (SUCCEEDED(manager->lpVtbl->GetCost(manager, &flags, NULL))) {
            if (flags & (NLM_CONNECTION_COST_FIXED | NLM_CONNECTION_COST_VARIABLE |
                         NLM_CONNECTION_COST_ROAMING | NLM_CONNECTION_COST_OVERDATALIMIT))
                result = COST_METERED;
            else if (flags & NLM_CONNECTION_COST_UNRESTRICTED) result = COST_UNMETERED;
        }
        manager->lpVtbl->Release(manager);
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return result;
}
#elif defined(MOI_LINUX)
#include <gio/gio.h>
static int query_cost(void) {
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, NULL);
    if (!bus) return COST_UNKNOWN;
    GVariant *reply = g_dbus_connection_call_sync(bus, "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager", "org.freedesktop.DBus.Properties", "Get",
        g_variant_new("(ss)", "org.freedesktop.NetworkManager", "Metered"),
        G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 800, NULL, NULL);
    g_object_unref(bus);
    if (!reply) return COST_UNKNOWN;
    GVariant *property;
    g_variant_get(reply, "(v)", &property);
    guint32 value = g_variant_is_of_type(property, G_VARIANT_TYPE_UINT32)
        ? g_variant_get_uint32(property) : 0;
    g_variant_unref(property);
    g_variant_unref(reply);
    // NetworkManager's explicit YES and NO. Do not promote its guesses.
    return value == 1 ? COST_METERED : value == 2 ? COST_UNMETERED : COST_UNKNOWN;
}
#else
// macOS exposes path expense, not a definite metering policy.
static int query_cost(void) { return COST_UNKNOWN; }
#endif
