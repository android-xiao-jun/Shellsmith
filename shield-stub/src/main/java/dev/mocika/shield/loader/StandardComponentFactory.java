package dev.mocika.shield.loader;

import android.annotation.TargetApi;
import android.content.pm.ApplicationInfo;

/** 标准模式沿用系统类加载器，原工厂在 Application 创建业务组件前就绪。 */
@TargetApi(28)
public final class StandardComponentFactory extends StubComponentFactory {
    @Override
    public ClassLoader instantiateClassLoader(ClassLoader defaultLoader, ApplicationInfo info) {
        return defaultLoader;
    }
}
