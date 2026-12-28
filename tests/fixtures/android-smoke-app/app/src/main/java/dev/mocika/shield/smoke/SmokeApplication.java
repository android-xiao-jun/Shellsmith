package dev.mocika.shield.smoke;

import android.app.Application;
import android.os.Process;
import android.util.Log;

import java.io.File;

public final class SmokeApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        File crashOnce = new File(getFilesDir(), "crash_memory_once");
        if (crashOnce.isFile() && crashOnce.delete()) {
            Log.i("MocikaSmoke", "MOCIKA_SMOKE_CRASH_ONCE");
            Process.killProcess(Process.myPid());
            System.exit(91);
        }
        if (BuildConfig.APPLICATION_ID.endsWith(".page16k") && android.os.Build.VERSION.SDK_INT >= 28
                && getPackageName().equals(Application.getProcessName())) {
            // 按主进程写入一次版本，避免重建 Activity 或启动独立服务时覆盖升级前的数据。
            long page = android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE);
            android.content.SharedPreferences state = getSharedPreferences("page_test", MODE_PRIVATE);
            int previous = state.getInt("version", 0);
            if (!state.edit().putInt("version", BuildConfig.VERSION_CODE).commit()) {
                throw new IllegalStateException("无法保存升级测试状态");
            }
            Log.i("MocikaSmoke", "MOCIKA_SMOKE_PAGE_" + page + "_" + previous
                    + "_" + BuildConfig.VERSION_CODE + "_OK");
        }
        Log.i("MocikaSmoke", "MOCIKA_SMOKE_APPLICATION_OK");
    }
}
