package com.example.firewall

/** גשר ל-libfwcore.so (Rust). השמות חייבים להתאים ל-Java_com_example_firewall_NativeCore_* ב-jni.rs. */
object NativeCore {
    init {
        System.loadLibrary("fwcore")
    }

    /**
     * חוסם עד ש-stop() נקרא (או שה-TUN נסגר). קורא ל-service.protect(fd) ול-service.uidOf(...)
     * מאותו thread. מחזיר 0 בסיום תקין, ערך שלילי בשגיאה.
     */
    external fun run(service: FirewallVpnService, tunFd: Int, mtu: Int): Int

    external fun stop()

    /** טקסט מדיניות (ראה Config.buildNative ו-policy.rs). אפשר לקרוא מכל thread, גם לפני run. */
    external fun setPolicy(text: String)

    /** kind: 0=אין רשת, 1=ווייפי, 2=סים, 3=אחר (למשל כבל). */
    external fun setNetwork(kind: Int, trusted: Boolean)
}
