# R8 для release (docs/plan-android-app.md, п. 14): журнал Android вирізається, навіть якщо виклик прийде з
# бібліотеки — у logcat нічого не потрапляє.
-assumenosideeffects class android.util.Log { *; }

# JNA і прив'язки UniFFI: нативна бібліотека шукає класи й поля за назвами.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class io.github.qrier_dev.qrier.ffi.** { *; }
-dontwarn java.awt.**
