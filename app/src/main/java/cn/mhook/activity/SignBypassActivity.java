package cn.mhook.activity;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.security.MessageDigest;
import java.util.Locale;

import cn.mhook.mhook.R;
import cn.mhook.mhook.xposed.dump.SignatureStrengthAnalyzer;
import cn.mhook.mhook.xposed.dump.util.ApkStaging;
import cn.mhook.widget.GlassToast;

/**
 * 签名强度检测：选 APK → 判定签名方案（v1/v2/v3/v3.1）与校验面（PMS / IO / SVC / 硬编码哈希）
 * → 输出 Lv.1~Lv.4 与对应绕过手段；可一键转免 root 重打包（NPatch sigBypass）。
 */
public class SignBypassActivity extends Activity {

    private static final int REQ_APK = 9300;
    public static final String EXTRA_APK_PATH = "apk_path";

    private TextView fileInfo, outLog, btnDetect;
    private ScrollView outScroll;
    private Uri apkUri;
    private String apkName = "";
    private File apkFile;
    private boolean busy;
    private final StringBuilder logBuf = new StringBuilder();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_sign_strength);
        fileInfo = findViewById(R.id.file_info);
        outLog = findViewById(R.id.out_log);
        outScroll = findViewById(R.id.out_scroll);
        btnDetect = findViewById(R.id.btn_detect);

        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.out_clear).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                logBuf.setLength(0);
                outLog.setText("");
            }
        });
        findViewById(R.id.btn_choose).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                pickApk();
            }
        });
        btnDetect.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (busy) return;
                if (apkUri == null) {
                    GlassToast.warning(SignBypassActivity.this, "请先选择 APK");
                    return;
                }
                startDetect();
            }
        });
        findViewById(R.id.btn_self).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dumpSelfSignature();
            }
        });
        findViewById(R.id.btn_shell).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                goRootless();
            }
        });

        String pre = getIntent().getStringExtra(EXTRA_APK_PATH);
        if (!TextUtils.isEmpty(pre)) {
            File f = new File(pre);
            if (f.isFile()) {
                apkFile = f;
                apkUri = Uri.fromFile(f);
                apkName = f.getName();
                fileInfo.setText("已选择：" + apkName);
                log("已选择：" + pre);
            }
        }
    }

    private void pickApk() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/vnd.android.package-archive");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/vnd.android.package-archive", "application/octet-stream"});
        try {
            startActivityForResult(intent, REQ_APK);
        } catch (Throwable t) {
            try {
                Intent i2 = new Intent(Intent.ACTION_GET_CONTENT);
                i2.addCategory(Intent.CATEGORY_OPENABLE);
                i2.setType("application/vnd.android.package-archive");
                startActivityForResult(i2, REQ_APK);
            } catch (Throwable t2) {
                GlassToast.warning(this, "无法打开文件选择器");
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_APK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            apkUri = data.getData();
            apkFile = null;
            apkName = ApkStaging.queryName(this, apkUri);
            if (TextUtils.isEmpty(apkName)) apkName = apkUri.getLastPathSegment();
            fileInfo.setText("已选择：" + apkName);
            log("已选择：" + apkName);
        }
    }

    private void startDetect() {
        busy = true;
        btnDetect.setEnabled(false);
        log("\n==== 开始签名强度检测 ====");
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File f = apkFile;
                    if (f == null || !f.isFile()) {
                        f = ApkStaging.stage(SignBypassActivity.this, apkUri);
                        apkFile = f;
                    }
                    String p = f.getAbsolutePath();
                    log("工作副本：" + p);
                    long t0 = System.currentTimeMillis();
                    SignatureStrengthAnalyzer.Report r = SignatureStrengthAnalyzer.analyze(SignBypassActivity.this, p);
                    log(SignatureStrengthAnalyzer.report(r));
                    log("\n检测耗时 " + (System.currentTimeMillis() - t0) + "ms");
                    log("\n对照表：");
                    log("  Lv.1 Java PMS 取签名        → Xposed SignBypass Lv.1");
                    log("  Lv.2 自读 APK / META-INF    → Xposed SignBypass Lv.2（叠加 IO 重定向）");
                    log("  Lv.3 安装来源 / SigningInfo → Xposed SignBypass Lv.3（叠加 SVC 拦截）");
                    log("  Lv.4 硬编码哈希 / Native    → 必须改包替换常量，纯 hook 无解");
                } catch (Throwable t) {
                    log("检测异常：" + t);
                } finally {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            btnDetect.setEnabled(true);
                        }
                    });
                }
            }
        }, "sig-detect").start();
    }

    private void dumpSelfSignature() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(),
                    android.content.pm.PackageManager.GET_SIGNATURES);
            log("\n---------- 当前应用签名 ----------");
            if (pi == null || pi.signatures == null || pi.signatures.length == 0) {
                log("未取到签名");
                return;
            }
            for (android.content.pm.Signature s : pi.signatures) {
                log("MD5：" + hex(MessageDigest.getInstance("MD5").digest(s.toByteArray())));
                log("SHA-1：" + hex(MessageDigest.getInstance("SHA-1").digest(s.toByteArray())));
                log("SHA-256：" + hex(MessageDigest.getInstance("SHA-256").digest(s.toByteArray())));
            }
        } catch (Throwable t) {
            log("读取签名失败：" + t);
        }
    }

    private void goRootless() {
        if (apkFile == null) {
            if (apkUri == null) {
                GlassToast.warning(this, "请先选择 APK");
                return;
            }
            try {
                apkFile = ApkStaging.stage(this, apkUri);
            } catch (Throwable t) {
                GlassToast.error(this, "读取 APK 失败：" + t);
                return;
            }
        }
        Intent i = new Intent(this, RootlessDumpActivity.class);
        i.putExtra(RootlessDumpActivity.EXTRA_APK_PATH, apkFile.getAbsolutePath());
        startActivity(i);
    }

    private void log(final String s) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                logBuf.append(s).append("\n");
                outLog.setText(logBuf.toString());
                outScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        outScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }

    private static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }
}
