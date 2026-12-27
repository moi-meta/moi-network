use super::{Result, TRUST};
use jni::{
    objects::{GlobalRef, JByteArray, JClass, JObject, JObjectArray, JValue},
    JNIEnv, JavaVM,
};
use rustls::{pki_types::CertificateDer, ClientConnection, RootCertStore};
use std::sync::OnceLock;

static BRIDGE: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();
#[no_mangle]
pub extern "system" fn Java_org_moi_network_TlsTrust_attach(env: JNIEnv, class: JClass) {
    if let (Ok(vm), Ok(class)) = (env.get_java_vm(), env.new_global_ref(class)) {
        let _ = BRIDGE.set((vm, class));
    }
}

fn call<T>(work: impl FnOnce(&mut JNIEnv, &GlobalRef) -> jni::errors::Result<T>) -> Result<T> {
    let (vm, class) = BRIDGE.get().ok_or(TRUST)?;
    let mut env = vm.attach_current_thread().map_err(|_| TRUST)?;
    let result = work(&mut env, class);
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| TRUST)
}

pub fn roots() -> Result<RootCertStore> {
    call(|env, class| {
        let roots = JObjectArray::from(env.call_static_method(class, "roots", "()[[B", &[])?.l()?);
        let mut store = RootCertStore::empty();
        for index in 0..env.get_array_length(&roots)? {
            let item = env.get_object_array_element(&roots, index)?;
            let bytes = env.convert_byte_array(JByteArray::from(item))?;
            let _ = store.add(CertificateDer::from(bytes));
        }
        Ok(store)
    })
    .and_then(|store| {
        if store.is_empty() {
            Err(TRUST)
        } else {
            Ok(store)
        }
    })
}

pub fn check(client: &ClientConnection, host: &str) -> Result<()> {
    let certs = client.peer_certificates().ok_or(TRUST)?;
    call(|env, class| {
        let chain = env.new_object_array(certs.len() as i32, "[B", JObject::null())?;
        for (i, cert) in certs.iter().enumerate() {
            let bytes = env.byte_array_from_slice(cert.as_ref())?;
            env.set_object_array_element(&chain, i as i32, bytes)?;
        }
        let name = env.new_string(host)?;
        env.call_static_method(
            class,
            "check",
            "([[BLjava/lang/String;)V",
            &[JValue::Object(&chain), JValue::Object(&name)],
        )?;
        Ok(())
    })
}
