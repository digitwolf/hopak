package org.hopak.app

import android.app.Application
import org.hopak.app.jni.HopakNative

class HopakApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        // Touch HopakNative early so JNI load status is ready before the first frame renders.
        HopakNative.isLoaded
    }
}
