package org.moi.network;

import android.app.Activity;
import android.net.wifi.WifiManager;
import org.moi.scheme.MoiService;

public final class MulticastLease implements MoiService {
    private WifiManager.MulticastLock lock;
    private Channel channel;
    public void attach(Activity activity, Channel sink) {
        channel = sink;
        WifiManager wifi = activity.getApplicationContext().getSystemService(WifiManager.class);
        if (wifi != null) {
            lock = wifi.createMulticastLock("moi:discovery");
            lock.setReferenceCounted(false);
        }
    }
    public void update(String value, boolean rtl) {}
    public void resume() {
        try {
            if (lock != null && !lock.isHeld()) lock.acquire();
            channel.emit(lock != null && lock.isHeld() ? "held" : "unavailable", "");
        } catch (RuntimeException error) { channel.emit("unavailable", ""); }
    }
    public void pause() {
        if (lock != null && lock.isHeld()) lock.release();
        channel.emit("released", "");
    }
    public void close() {
        if (lock != null && lock.isHeld()) lock.release();
        lock = null;
    }
}
