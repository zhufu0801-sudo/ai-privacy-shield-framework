# AI 隐私盾：用 Windows 自带的文字识别读出图片或 PDF 页里的字。不联网，不下载任何模型。
# 输出一行 JSON：{"pages":[{"page":0,"text":"..."}],"language":"zh-Hans-CN"}，出错时 {"error":"OCR_..."}。
# 需要 Windows PowerShell 5.1（powershell.exe），不是 pwsh。
param(
    [string]$Path = "",
    [string]$Pages = "",
    [string]$Language = "",
    [switch]$SelfTest
)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

function Done($Value) { [Console]::Out.WriteLine(($Value | ConvertTo-Json -Compress -Depth 5)); exit 0 }
function Fail([string]$Code) { Done @{ error = $Code } }

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
    $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime]
    $null = [Windows.Data.Pdf.PdfDocument, Windows.Data.Pdf, ContentType = WindowsRuntime]
    $null = [Windows.Data.Pdf.PdfPageRenderOptions, Windows.Data.Pdf, ContentType = WindowsRuntime]
    $null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]
    $Extensions = [System.WindowsRuntimeSystemExtensions].GetMethods()
    $AsTaskOperation = ($Extensions | Where-Object {
            $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    $AsTaskAction = ($Extensions | Where-Object {
            $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
} catch { Fail "OCR_NOT_AVAILABLE" }

function Await($Operation, [Type]$ResultType) {
    $Task = $AsTaskOperation.MakeGenericMethod($ResultType).Invoke($null, @($Operation))
    $null = $Task.Wait(-1)
    $Task.Result
}
function AwaitAction($Action) {
    $Task = $AsTaskAction.Invoke($null, @($Action))
    $null = $Task.Wait(-1)
}

# Which recognisers to use: the one asked for, or Chinese / Japanese / the user's own.
$Engines = @()
try {
    if ($Language) {
        $One = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage((New-Object Windows.Globalization.Language $Language))
        if ($One) { $Engines += $One }
    } else {
        $Mine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        if ($Mine) { $Engines += $Mine }
        foreach ($Available in [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages) {
            $Tag = $Available.LanguageTag
            if (($Tag -like "ja*" -or $Tag -like "zh-Hans*") -and
                -not ($Engines | Where-Object { $_.RecognizerLanguage.LanguageTag -eq $Tag })) {
                $Other = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($Available)
                if ($Other) { $Engines += $Other }
            }
        }
    }
} catch { Fail "OCR_NOT_AVAILABLE" }
if ($Engines.Count -eq 0) { Fail "OCR_NO_LANGUAGE" }

function Read-Bitmap($Stream) {
    $Decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($Stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $Limit = [Windows.Media.Ocr.OcrEngine]::MaxImageDimension
    $Largest = [Math]::Max($Decoder.PixelWidth, $Decoder.PixelHeight)
    if ($Largest -le $Limit) {
        return Await ($Decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    }
    $Transform = New-Object Windows.Graphics.Imaging.BitmapTransform
    $Transform.ScaledWidth = [uint32][Math]::Floor($Decoder.PixelWidth * $Limit / $Largest)
    $Transform.ScaledHeight = [uint32][Math]::Floor($Decoder.PixelHeight * $Limit / $Largest)
    Await ($Decoder.GetSoftwareBitmapAsync(
            [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
            [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied,
            $Transform,
            [Windows.Graphics.Imaging.ExifOrientationMode]::RespectExifOrientation,
            [Windows.Graphics.Imaging.ColorManagementMode]::DoNotColorManage)) ([Windows.Graphics.Imaging.SoftwareBitmap])
}

$script:Used = ""
function Read-Text($Bitmap) {
    # Kana only come out of the Japanese recogniser: where it finds some, the text is Japanese.
    $Best = ""
    foreach ($Engine in $Engines) {
        $Result = Await ($Engine.RecognizeAsync($Bitmap)) ([Windows.Media.Ocr.OcrResult])
        $Text = (($Result.Lines | ForEach-Object { $_.Text }) -join "`n")
        $Tag = $Engine.RecognizerLanguage.LanguageTag
        $Kana = ([regex]::Matches($Text, "[\u3040-\u30ff]")).Count
        if ($Tag -like "ja*" -and $Kana -ge 3) { $script:Used = $Tag; return $Text }
        if ($Text.Length -gt $Best.Length -and -not ($Tag -like "ja*")) { $Best = $Text; $script:Used = $Tag }
        elseif (-not $Best -and $Text) { $Best = $Text; $script:Used = $Tag }
    }
    $Best
}

try {
    if ($SelfTest) {
        # A picture with known words is drawn, saved and read back.
        Add-Type -AssemblyName System.Drawing
        $Words = "AI Privacy Shield 12345"
        $Picture = New-Object System.Drawing.Bitmap 900, 160
        $Canvas = [System.Drawing.Graphics]::FromImage($Picture)
        $Canvas.Clear([System.Drawing.Color]::White)
        $Font = New-Object System.Drawing.Font "Arial", 36
        $Canvas.DrawString($Words, $Font, [System.Drawing.Brushes]::Black, 20, 40)
        $Path = Join-Path ([System.IO.Path]::GetTempPath()) ("shield-ocr-" + [Guid]::NewGuid().ToString("N") + ".png")
        $Picture.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        $Canvas.Dispose(); $Picture.Dispose()
    }
    $Path = (Resolve-Path -LiteralPath $Path).ProviderPath
    $File = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Path)) ([Windows.Storage.StorageFile])
    $Found = @()
    if ($Path.ToLower().EndsWith(".pdf")) {
        $Document = Await ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($File)) ([Windows.Data.Pdf.PdfDocument])
        $Wanted = if ($Pages) { $Pages.Split(",") | ForEach-Object { [int]$_ } } else { 0..($Document.PageCount - 1) }
        foreach ($Index in $Wanted) {
            if ($Index -lt 0 -or $Index -ge $Document.PageCount) { continue }
            $Page = $Document.GetPage([uint32]$Index)
            $Stream = New-Object Windows.Storage.Streams.InMemoryRandomAccessStream
            $Options = New-Object Windows.Data.Pdf.PdfPageRenderOptions
            # About 240 dots per inch, and not wider than 3000 dots.
            $Options.DestinationWidth = [uint32][Math]::Min(3000, [Math]::Round($Page.Size.Width * 2.5))
            AwaitAction ($Page.RenderToStreamAsync($Stream, $Options))
            $Text = Read-Text (Read-Bitmap $Stream)
            $Found += @{ page = $Index; text = [string]$Text }
            $Page.Dispose(); $Stream.Dispose()
        }
    } else {
        $Stream = Await ($File.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $Text = Read-Text (Read-Bitmap $Stream)
        $Found += @{ page = 0; text = [string]$Text }
        $Stream.Dispose()
    }
    if ($SelfTest) {
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        $Read = if ($Found.Count) { $Found[0].text } else { "" }
        Done @{ selfTest = $true; passed = ($Read -match "Privacy" -and $Read -match "12345"); text = $Read; language = $script:Used }
    }
    Done @{ pages = @($Found); language = $script:Used }
} catch {
    Fail "OCR_FAILED"
}
