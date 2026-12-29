# CodeSpider ile Infistar kullanımı

[İngilizce kılavuz](infistar.md).

Infistar, savunma amaçlı kod incelemesi için isteğe bağlı bir LLM sağlayıcısıdır. GitHub veya Gitea yapılandırmanızın yerini almaz. İnceleme servisi, pull request diff'i gibi inceleme verilerini yapılandırdığınız LLM'ye gönderir. Özel bir depoda kullanmadan önce kurumunuzun politikasını ve Infistar'ın veri işleme koşullarını kontrol edin.

## Hesap açın ve API anahtarı oluşturun

1. [Referans olmadan kaydolun](https://infistar.ai/register), e-postanızı doğrulayın ve giriş yapın. İsterseniz [referans bağlantısını](https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link) kullanabilirsiniz. Infistar'ın [referans koşulları](https://doc.infistar.ai/en/promotion/affiliate-promotion) karşılandığında referans veren kişi avantaj elde edebilir. CodeSpider referans kodu gerektirmez.
2. **Console → Token Management → Add Token** yolundan CodeSpider için ayrı bir anahtar oluşturun. İhtiyacınız olan modellere erişebilen bir grup seçin ve inceleme trafiğine uygun bir kota belirleyin. Ayrıntılar için [anahtar ve izin kılavuzuna](https://doc.infistar.ai/en/integration-guides/authentication-permissions) bakın.
3. Anahtarı CodeSpider sürecine `INFISTAR_API_KEY` ortam değişkeniyle verin veya erişimi kısıtlı bir dosya olarak bağlayıp yolunu `llm.infistar_api_key_file` alanına yazın. Bu alan ayarlanmışsa dosya ortam değişkeninden önceliklidir. Unix'te normal bir dosya kullanın ve grup ile diğer kullanıcılara hiçbir erişim izni vermeyin (örneğin `0600`). Mutlak yol tercih edin; göreli yollar sürecin çalışma dizininden çözülür. Anahtarı YAML'a, komut satırına veya Git'e yazmayın. Infistar için `llm.api_key` kabul edilmez.
4. Model çağrısı yapmadan önce **Console → Wallet** bölümünde bakiyenizi kontrol edin. Gerçek istek ücretleri **Console → Usage Logs** bölümünde görünür.

CodeSpider varsayılan olarak `https://infistar.ai/v1` adresini kullanır. Çin ana karası için `llm.base_url: https://infistar.cc/v1` ayarını kullanın. Tam uç nokta yolunu veya kullanımdan kaldırılan Coneverse adresini değil, `/v1` ile biten resmi API adresini girin.

## Model kimliklerini bulun ve seçin

`INFISTAR_API_KEY` ayarlandıktan sonra model listesini çağırın. Bu komut normal servis yapılandırmasını okumaz ve GitHub veya Gitea kimlik bilgileri istemez:

```sh
codespider providers infistar models
```

Bölgesel adres veya bağlı anahtar dosyası kullanıyorsanız `-f` ile YAML dosyası verin. Listeleme için Infistar ayarları yeterlidir; model ya da GitHub/Gitea yapılandırması gerekmez. Bağlı anahtar dosyasıyla Çin ana karası örneği:

```yaml
llm:
  provider: infistar
  base_url: https://infistar.cc/v1
  infistar_api_key_file: /run/secrets/infistar-api-key
```

```sh
codespider providers infistar models -f codespider.yaml
```

Kimlik doğrulamalı liste, anahtarınıza ve grubuna açık model kimliklerini sıralı olarak verir. Kimliği öneki, noktalaması ve büyük/küçük harfleriyle birlikte aynen kopyalayın. [Model Square](https://infistar.ai/pricing) üzerinde seçtiğiniz modelin **Chat Completions** uç noktasını ve incelemede gerekli özellikleri (gerekiyorsa araç çağırma dahil) desteklediğini doğrulayın. [Models API](https://doc.infistar.ai/en/api-reference/models) her model için uç nokta uyumluluğunu, akışı, JSON modunu, akıl yürütme seçeneklerini, araç çağırmayı, önbelleği ya da bağlam ve çıktı sınırlarını doğrulamaz.

Servis yapılandırmasında birincil `llm.model` değerini ve kullanıyorsanız `llm.fast_model` değerini ayarlayın. Aşağıdaki örnek değeri seçtiğiniz tam kimlikle değiştirin. Akışı veya akıl yürütme ayarını ancak kullandığınız modelin ve yönlendirmenin desteklediğini doğruladıktan sonra etkinleştirin. Çıktı sınırını inceleme için gereken uzunluğa göre belirleyin.

```yaml
llm:
  provider: infistar
  model: "TAM_MODEL_KIMLIGI"
  stream: false
  max_output_tokens: 4096
```

Mevcut GitHub/Gitea ve servis ayarlarınızı koruyun. İnceleme başlatmadan önce model kimliklerini kontrol edin:

```sh
codespider providers infistar check -f codespider.yaml
```

`check` komutu kimlik doğrulamalı katalogda birincil ve varsa hızlı model kimliğini arar. Yapılandırılmış seçenekleri ayrı gösterir ve model çağrısı yapmaz. Listelenen bir model yine de sohbet isteğini veya modele özel bir seçeneği reddedebilir.

İnceleme agent'ı gelen araç çağrılarını sırayla yürütür. Akış, çıktı sınırı ve akıl yürütme ayarı yalnızca birincil model kimliğine uygulanır. CodeSpider diğer kimliklere bu seçenekleri otomatik göndermez. Sağlayıcı, anahtar veya birincil modeli değiştirdiğinizde servisi yeniden başlatın. Operasyon konsolu etkin modeli ve sağlayıcıyı gösterir; korumalı `/status` uç noktası sağlayıcının bildirdiği kullanımı ve akış sürelerini de içerir.

## Yalnızca yetkiniz varsa model çağrısını sınayın

Ücret doğurabilecek bir model çağrısı yapma yetkiniz varsa şu komutlardan biriyle tek bir modu sınayın:

```sh
codespider providers infistar probe -model 'TAM_MODEL_KIMLIGI' -f codespider.yaml
codespider providers infistar probe -model 'TAM_MODEL_KIMLIGI' -stream -f codespider.yaml
codespider providers infistar probe -model 'TAM_MODEL_KIMLIGI' -json-mode -f codespider.yaml
```

Infistar üzerindeki `deepseek-v4.1-flash` için sınırlı JSON denemesinde `-json-mode -no-thinking` kullanın. `-no-thinking`, yalnızca bu istekte `thinking: {"type":"disabled"}` gönderir. Bu seçeneği düşünme ayarını belgelemeyen rotalarda kullanmayın.

`-f` verilmezse uluslararası adres ve `INFISTAR_API_KEY` kullanılır. Her çalıştırma, sabit ve sentetik bir Chat Completions isteği gönderir, en fazla 32 çıktı tokeni ister ve yeniden deneme yapmaz. Ctrl-C yerel isteği iptal eder. CodeSpider kaynak kodu, istemi veya model yanıtını yazdırmaz. JSON denemesi yalnızca geçerli bir JSON nesnesi bekler; şema doğrulamaz. `-stream` ile `-json-mode` aynı anda kullanılamaz. Başarılı deneme yalnızca o istekteki modu doğrular; araç çağırmayı veya başka rotaları doğrulamaz.

Komut, çağrı süresini, ilk token süresini, token sayılarını ve önbellekten okunan istem tokenlerini yalnızca bu bilgiler varsa gösterir. Kullanım ya da önbellek verisinin yokluğu, değerin sıfır olduğu anlamına gelmez. Infistar, destekleyen rotalarda [istem önekinin otomatik önbelleğe alındığını](https://infistar.ai/openai-compatible-api) belgeliyor. Mümkünse tekrar eden istem öneklerini değiştirmeyin. Gerçek ücreti Usage Logs bölümünde kontrol edin; deneme komutu ücret tahmin etmez.

## Katalog ve çağrı hatalarını giderin

| Sonuç | Kontrol edilecek nokta |
| --- | --- |
| `401` | Anahtar eksiksiz ve etkin olmalı. Anahtar dosyası ayarlıysa ortam değişkeni yerine dosyayı kontrol edin. |
| `402` | Console Wallet üzerinde seçilen rota için yeterli bakiye olmalı. |
| `403` | Anahtar grubu ve hesap izinleri erişime izin vermeli. |
| `404` veya model kimliği listede yok | Bölgesel adres `/v1` ile bitmeli, kimlik listedeki değerle tam eşleşmeli ve Model Square'de Chat Completions görünmeli. |
| Denemede `400` veya `422` | Model ve rota, çıktı sınırı ve varsa JSON modu dahil istenen seçenekleri kabul etmeli. |
| `429` | Hesap, anahtar ve rota sınırlarını veya sağlayıcı kapasitesini kontrol edin. Yeniden denemeden önce bekleyin. |
| Kullanım bilgisi ya da ilk token süresi yok | Rota, kullanım verisini göndermemiş olabilir. İlk token süresi yalnızca akışta içerik geldiğinde ölçülür. |

Düşük bir `llm.max_output_tokens` sınırında CodeSpider yanıtın tamamlanmadığını bildirirse modelin akıl yürütme ve araç argümanları için ayrılan bütçeyi tüketip tüketmediğini kontrol edin. Önceki çalışmayı ve kullanımını incelemeden yeniden denemeyin. Sentetik DeepSeek staging PR’ında 128 token bir tur için yetmedi; 384 token sınırıyla yapılan tek tekrar tamamlandı. Bu değer diğer PR’lar için varsayılan öneri değildir.

Sağlayıcıya özel ayrıntılar için [Infistar'ın HTTP hata kılavuzuna](https://doc.infistar.ai/en/troubleshooting/http-status-troubleshooting) bakın. Destek isterken HTTP durum kodunu paylaşın; anahtarı, istemi veya ham yanıt gövdesini paylaşmayın.

[Entegrasyon PR’ı #79](https://github.com/Eresus-Security-OSS/CodeSpider/pull/79), kimlik doğrulamalı keşfi, `gpt-4.1-nano` ile akışsız isteği ve `deepseek-v4.1-flash` ile canlı akışı, JSON modunu ve salt okunur araç turunu belgeliyor. [Rebase sonrası Gitea staging testi](https://github.com/Eresus-Security-OSS/CodeSpider/pull/79#issuecomment-8158968543), imzalı webhook teslimini ve DeepSeek incelemesinin Gitea’da yayımlandığını doğruladı. Bu, üretim dağıtımı değildi. Üretime geçmeden önce gerçek fatura tutarını karşılaştırın ve hedef ortamı doğrulayın.
