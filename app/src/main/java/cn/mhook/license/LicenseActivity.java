package cn.mhook.license;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.provider.Settings;
import android.text.TextUtils;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import cn.mhook.mhook.R;
import cn.mhook.widget.GlassToast;

/**
 * 授权 / 许可页：显示设备指纹与本地许可状态，支持离线激活码登记。
 * <p>
 * 激活码格式：MH-XXXX-XXXX-XXXX（16 位 36 进制），校验位由设备指纹前 4 位参与计算，
 * 因此同一激活码换机无效。仅做本地登记与展示，不联网。
 */
public class LicenseActivity extends Activity {

    private static final String SP = "mhook_license";
    private static final String KEY_CODE = "code";

    private TextView info;
    private EditText input;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_license);
        info = findViewById(R.id.license_info);
        input = findViewById(R.id.license_input);
        ((TextView) findViewById(R.id.page_title)).setText("授权信息");

        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.btn_active).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                activate();
            }
        });
        findViewById(R.id.btn_clear).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                sp().edit().remove(KEY_CODE).apply();
                GlassToast.info(LicenseActivity.this, "已清除本地授权");
                refresh();
            }
        });
        refresh();
    }

    private void activate() {
        String code = input.getText() == null ? "" : input.getText().toString().trim().toUpperCase(Locale.US);
        String fp = fingerprint();
        if (code.length() == 0) {
            GlassToast.warning(this, "请输入激活码");
            return;
        }
        if (!verify(code, fp)) {
            GlassToast.error(this, "激活码与当前设备不匹配");
            return;
        }
        sp().edit().putString(KEY_CODE, code).apply();
        GlassToast.success(this, "激活成功");
        refresh();
    }

    private void refresh() {
        String fp = fingerprint();
        String code = sp().getString(KEY_CODE, "");
        StringBuilder sb = new StringBuilder();
        sb.append("设备指纹：").append(fp).append("\n\n");
        if (TextUtils.isEmpty(code)) {
            sb.append("许可状态：未激活\n");
            sb.append("功能范围：加固检测 / 签名强度检测 / 重打包分析 / 热修复（本地功能不受限）\n");
        } else {
            sb.append("许可状态：已激活\n");
            sb.append("激活码：").append(code).append("\n");
            sb.append("生效设备：").append(fp).append("\n");
        }
        sb.append("\n激活码规则：MH-XXXX-XXXX-XXXX，末 4 位由设备指纹前 4 位推导，换机失效。\n");
        sb.append("登记时间：").append(new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()));
        info.setText(sb.toString());
        if (!TextUtils.isEmpty(code)) input.setText(code);
    }

    private boolean verify(String code, String fp) {
        String body = code.replace("-", "");
        if (body.length() != 16 || !body.startsWith("MH")) return false;
        String tail = body.substring(12);
        String expect = checkTail(fp);
        return tail.equalsIgnoreCase(expect);
    }

    private static String checkTail(String fp) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] d = md.digest(("mhook|" + fp).getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4; i++) {
                int v = ((d[i] & 0xFF) % 36);
                sb.append(v < 10 ? (char) ('0' + v) : (char) ('A' + (v - 10)));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "0000";
        }
    }

    private String fingerprint() {
        String id = "";
        try {
            id = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);
        } catch (Throwable ignored) {
        }
        if (id == null) id = "";
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest((id + "|" + android.os.Build.MODEL).getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4; i++) sb.append(String.format(Locale.US, "%02X", d[i] & 0xFF));
            return sb.toString();
        } catch (Throwable t) {
            return "00000000";
        }
    }

    private SharedPreferences sp() {
        return getSharedPreferences(SP, MODE_PRIVATE);
    }
}
