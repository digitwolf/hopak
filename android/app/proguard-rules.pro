-keep object org.hopak.app.jni.HopakNative { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
-keepattributes *Annotation*, InnerClasses, Signature
-dontwarn sun.misc.Unsafe
