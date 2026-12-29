plugins {
  id("com.android.library")
}

android {
  namespace = "tybuilds.two.soterstubs"
  compileSdk = 37

  defaultConfig {
    minSdk = 28
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
  }
}
