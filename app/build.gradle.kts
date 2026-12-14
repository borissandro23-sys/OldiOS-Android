plugins {
    id("com.android.application")
}

android {
    namespace = "sys.borissandro23.oldios"
    compileSdk = 35
    buildFeatures {\n        buildConfig = true\n    }\n
    defaultConfig {
        applicationId = "sys.borissandro23.oldios"
        minSdk = 26
        targetSdk = 35
        versionCode = providers.gradleProperty("appVersionCode").orElse("1").get().toInt()
        versionName = providers.gradleProperty("appVersionName").orElse("0.1.0").get()
    }
}
