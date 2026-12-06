#[derive(Debug, Clone, Copy)]
pub struct PresetDef {
    pub name: &'static str,
    pub description: &'static str,
    pub entries: &'static [&'static str],
}

pub const PRESETS: &[PresetDef] = &[
    PresetDef {
        name: "wechat",
        description: "微信 macOS 客户端（登录、消息、图片、语音、文件、小程序）",
        entries: &[
            "*.weixin.qq.com",
            "*.wx.qq.com",
            "*.wechat.com",
            "*.weixinbridge.com",
            "*.servicewechat.com",
            "*.qpic.cn",
            "*.qlogo.cn",
            "*.gtimg.cn",
            "*.gtimg.com",
            "*.captcha.qq.com",
            "*.wechatpay.cn",
            "*.tenpay.com",
        ],
    },
    PresetDef {
        name: "qq",
        description: "QQ macOS 客户端（登录、消息、图片、文件；不放行视频/新闻等无关站）",
        entries: &[
            "*.im.qq.com",
            "*.ptlogin2.qq.com",
            "*.3g.qq.com",
            "*.msf.qq.com",
            "*.nt.qq.com",
            "*.nt.qq.com.cn",
            "*.ftn.qq.com",
            "*.sec.qq.com",
            "*.captcha.qq.com",
            "*.idqqimg.com",
            "*.qpic.cn",
            "*.qlogo.cn",
            "*.gtimg.cn",
            "*.gtimg.com",
            "*.im.qcloud.com",
            "*.my-imcloud.com",
            "*.im.tencent.cn",
        ],
    },
    PresetDef {
        name: "todesk",
        description: "ToDesk 远程控制域名（信令与登录；公网直连裸 IP 需按需补充）",
        entries: &["*.todesk.com"],
    },
];

pub fn find_preset(name: &str) -> Option<&'static PresetDef> {
    let key = name.trim().to_ascii_lowercase();
    PRESETS.iter().find(|p| p.name == key)
}

pub fn available_preset_names() -> Vec<&'static str> {
    PRESETS.iter().map(|p| p.name).collect()
}
