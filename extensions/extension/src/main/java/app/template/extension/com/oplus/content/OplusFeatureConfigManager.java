package com.oplus.content;

public class OplusFeatureConfigManager {
    public static OplusFeatureConfigManager getInstance() {
        return new OplusFeatureConfigManager();
    }
    public boolean hasFeature(String name) {
        return true;
    }
}
