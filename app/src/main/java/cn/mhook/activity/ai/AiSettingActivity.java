package cn.mhook.activity.ai;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import com.alibaba.fastjson.JSONArray;

import cn.mhook.ai.AiClient;
import cn.mhook.ai.AiSetting;
import cn.mhook.mhook.R;
import cn.mhook.widget.GlassToast;

public class AiSettingActivity extends Activity {

    private EditText etBaseUrl, etApiKey, etModel, etMaxTokens, etMaxSteps, etCustomPrompt;
    private TextView testResult;
    private boolean keyVisible = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_ai_setting);

        etBaseUrl = findViewById(R.id.et_base_url);
        etApiKey = findViewById(R.id.et_api_key);
        etModel = findViewById(R.id.et_model);
        etMaxTokens = findViewById(R.id.et_max_tokens);
        etMaxSteps = findViewById(R.id.et_max_steps);
        etCustomPrompt = findViewById(R.id.et_custom_prompt);
        testResult = findViewById(R.id.test_result);

        etBaseUrl.setText(AiSetting.baseUrl(this));
        etApiKey.setText(AiSetting.apiKey(this));
        etModel.setText(AiSetting.model(this));
        etMaxTokens.setText(String.valueOf(AiSetting.maxTokens(this)));
        etMaxSteps.setText(String.valueOf(AiSetting.maxSteps(this)));
        etCustomPrompt.setText(AiSetting.customPrompt(this));

        findViewById(R.id.btn_pick_model).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pickModel();
            }
        });

        findViewById(R.id.btn_skill_manage).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new android.content.Intent(AiSettingActivity.this, SkillManageActivity.class));
            }
        });

        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.btn_eye).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                keyVisible = !keyVisible;
                etApiKey.setInputType(keyVisible
                        ? InputType.TYPE_CLASS_TEXT
                        : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
                etApiKey.setSelection(etApiKey.getText().length());
            }
        });
        findViewById(R.id.btn_test).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveSettings();
                testConnection();
            }
        });
        findViewById(R.id.btn_cancel).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.btn_save).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveSettings();
                GlassToast.success(AiSettingActivity.this, "已保存");
                finish();
            }
        });
    }

    // ---------------- 拉起模型 ----------------

    private void pickModel() {
        final String base = etBaseUrl.getText().toString().trim();
        final String key = etApiKey.getText().toString().trim();
        if (base.isEmpty()) {
            GlassToast.warning(this, "先填 API 地址");
            return;
        }
        final android.app.ProgressDialog pd = new android.app.ProgressDialog(this);
        pd.setMessage("正在拉取模型列表…");
        pd.setCancelable(true);
        pd.show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    final java.util.List<String> list = requestModels(base, key);
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            dismissQuiet(pd);
                            if (list.isEmpty()) {
                                GlassToast.warning(AiSettingActivity.this, "接口返回空列表，检查 base_url 是否带 /v1");
                                return;
                            }
                            showModelPicker(list);
                        }
                    });
                } catch (final Throwable t) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            dismissQuiet(pd);
                            GlassToast.error(AiSettingActivity.this, "拉取失败：" + brief(t.getMessage()));
                        }
                    });
                }
            }
        }, "pick-model").start();
    }

    /** GET {base}/models，兼容 OpenAI(data[].id) / Ollama(models[].name) / 裸数组三种返回。 */
    private java.util.List<String> requestModels(String base, String key) throws Exception {
        String url = base.replaceAll("/+$", "");
        if (!url.endsWith("/models")) url = url + "/models";
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
        c.setConnectTimeout(15000);
        c.setReadTimeout(25000);
        c.setRequestMethod("GET");
        c.setRequestProperty("Accept", "application/json");
        if (!key.isEmpty()) c.setRequestProperty("Authorization", "Bearer " + key);
        int code = c.getResponseCode();
        java.io.InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        String body = readAll(in);
        if (code >= 400) throw new Exception("HTTP " + code + " " + brief(body));

        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        Object root = com.alibaba.fastjson.JSON.parse(body);
        collectModelIds(root, out);
        java.util.List<String> list = new java.util.ArrayList<>(out);
        java.util.Collections.sort(list, String.CASE_INSENSITIVE_ORDER);
        return list;
    }

    private void collectModelIds(Object node, java.util.Set<String> out) {
        if (node == null) return;
        if (node instanceof com.alibaba.fastjson.JSONArray) {
            for (Object o : (com.alibaba.fastjson.JSONArray) node) collectModelIds(o, out);
            return;
        }
        if (node instanceof com.alibaba.fastjson.JSONObject) {
            com.alibaba.fastjson.JSONObject o = (com.alibaba.fastjson.JSONObject) node;
            String id = o.getString("id");
            if (id == null) id = o.getString("name");
            if (id == null) id = o.getString("model");
            if (id != null && !id.trim().isEmpty() && !out.contains(id.trim())) {
                out.add(id.trim());
            }
            for (String k : o.keySet()) {
                Object v = o.get(k);
                if (v instanceof com.alibaba.fastjson.JSONArray || v instanceof com.alibaba.fastjson.JSONObject) {
                    collectModelIds(v, out);
                }
            }
        }
    }

    private void showModelPicker(final java.util.List<String> all) {
        int dp = (int) getResources().getDisplayMetrics().density;
        final android.widget.LinearLayout box = new android.widget.LinearLayout(this);
        box.setOrientation(android.widget.LinearLayout.VERTICAL);
        box.setPadding(dp * 16, dp * 8, dp * 16, 0);

        final EditText search = new EditText(this);
        search.setHint("搜索模型（" + all.size() + " 个）");
        search.setSingleLine(true);
        search.setTextSize(14);
        search.setInputType(InputType.TYPE_CLASS_TEXT);
        box.addView(search, new android.widget.LinearLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT,
                android.widget.LinearLayout.LayoutParams.WRAP_CONTENT));

        final java.util.ArrayList<String> shown = new java.util.ArrayList<>(all);
        final android.widget.ArrayAdapter<String> ad = new android.widget.ArrayAdapter<>(
                this, android.R.layout.simple_list_item_1, shown);
        final android.widget.ListView lv = new android.widget.ListView(this);
        lv.setAdapter(ad);
        lv.setFastScrollEnabled(true);
        box.addView(lv, new android.widget.LinearLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT, dp * 340));

        final android.app.AlertDialog dlg = new android.app.AlertDialog.Builder(this)
                .setTitle("选择模型")
                .setView(box)
                .setNegativeButton("取消", null)
                .create();

        search.addTextChangedListener(new android.text.TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void onTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void afterTextChanged(android.text.Editable e) {
                String q = e.toString().trim().toLowerCase(java.util.Locale.US);
                shown.clear();
                for (String m : all) {
                    if (q.isEmpty() || m.toLowerCase(java.util.Locale.US).contains(q)) shown.add(m);
                }
                ad.notifyDataSetChanged();
                lv.setSelection(0);
            }
        });

        lv.setOnItemClickListener(new android.widget.AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(android.widget.AdapterView<?> p, View v, int pos, long id) {
                String m = ad.getItem(pos);
                if (m != null) {
                    etModel.setText(m);
                    etModel.setSelection(m.length());
                }
                dlg.dismiss();
            }
        });

        dlg.show();
    }

    private static void dismissQuiet(android.app.Dialog d) {
        try {
            if (d != null && d.isShowing()) d.dismiss();
        } catch (Throwable ignored) {
        }
    }

    private static String readAll(java.io.InputStream in) throws Exception {
        if (in == null) return "";
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
        in.close();
        return new String(bo.toByteArray(), "UTF-8");
    }

    private static String brief(String s) {
        if (s == null) return "";
        return s.length() > 160 ? s.substring(0, 160) + "…" : s;
    }

    private void saveSettings() {
        AiSetting.setBaseUrl(this, etBaseUrl.getText().toString());
        AiSetting.setApiKey(this, etApiKey.getText().toString());
        AiSetting.setModel(this, etModel.getText().toString());
        try {
            AiSetting.setMaxTokens(this, Integer.parseInt(etMaxTokens.getText().toString().trim()));
        } catch (Throwable ignored) {
        }
        try {
            AiSetting.setMaxSteps(this, Integer.parseInt(etMaxSteps.getText().toString().trim()));
        } catch (Throwable ignored) {
        }
        AiSetting.setCustomPrompt(this, etCustomPrompt.getText().toString());
    }

    private void testConnection() {
        if (AiSetting.baseUrl(this).isEmpty() || AiSetting.apiKey(this).isEmpty() || AiSetting.model(this).isEmpty()) {
            showResult("请先填写 API 地址 / Key / 模型", false);
            return;
        }
        showResult("正在测试连接...", true);
        AiClient.stream(this,
                "你是连通性测试助手，只回复 OK 即可，不要输出其他内容。",
                "测试连接，请回复 OK。",
                new AiClient.Listener() {
                    @Override
                    public void onDelta(String text) {
                    }

                    @Override
                    public void onReasoning(String text) {
                    }

                    @Override
                    public void onToolCalls(JSONArray toolCalls) {
                    }

                    @Override
                    public void onDone(String fullText) {
                        String r = fullText == null ? "" : fullText.trim();
                        showResult("连接成功：" + (r.isEmpty() ? "已响应" : r), true);
                    }

                    @Override
                    public void onError(Throwable t) {
                        showResult("连接失败：" + t.getMessage(), false);
                    }
                });
    }

    private void showResult(String msg, boolean success) {
        testResult.setVisibility(View.VISIBLE);
        testResult.setText(msg);
        testResult.setTextColor(getResources().getColor(
                success ? R.color.glass_accent_green : R.color.glass_accent_red));
    }
}
