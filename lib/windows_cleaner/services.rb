require "nakicommon/refinements"
using ::Nakicommon::RefinementArray

module WindowsCleaner
  class Services

    require "json"

    class Service

        attr_reader :data
        def initialize hash, executor
          fail if hash.include? "real_name"
          fail hash["Name"].inspect if hash["Name"][/[^a-z0-9_. ]/i]
          abort "empty \"PathName\" -- run \"sc.exe delete #{hash["Name"]}\" or delete \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\#{hash["Name"]}\\\" from registry and retry (escape whitespace in both)" unless hash["PathName"]
          @executor = executor
          @data = hash
          case hash["StartName"]
          when nil
            a = hash["Name"][/_[0-9a-f]{5}\z/]
            fail unless a
            b = hash["DisplayName"][/_[0-9a-f]{5}\z/]
            fail unless a == b
            @real_name = $`
          when "Manual",
               "LocalSystem",
               "localSystem",
               "NT AUTHORITY\\LocalService",
               "NT Authority\\LocalService",
               "NT AUTHORITY\\NetworkService",
               "NT Authority\\NetworkService"
            fail if hash["Name"][/_[0-9a-f]{5}\z/]
            fail if hash["DisplayName"][/_[0-9a-f]{5}\z/]
          else
            fail
          end
        end

        def [](field)
          "real_name" == field ? @real_name : @data.fetch(field)
        end

        def signature
          require "skjvs"
          store = ::SKJVS::OneFile.new "AuthenticodeSignature.jsonl"
          store[self["Name"]] ||= begin
            ::STDERR.puts "inspecting service #{self["Name"].inspect} ..."
            ::JSON.parse(
              @executor.execute_powershell <<~PS
                # (c) Qwen

                # TODO: (Get-ItemProperty $regParams).ServiceDll может быть null, и ExpandEnvironmentVariables($null) бросит исключение. Проверяй наличие свойства.
                # TODO: ImagePath из реестра часто содержит %SystemRoot% или \SystemRoot\ — ты его не разворачиваешь, и Test-Path упадёт. Проще вообще не ходить в ImagePath: PathName из WMI уже развёрнут, бери его, а из реестра только Parameters\ServiceDll.
                # TODO: JSON подписи гоняешь без Base64, в отличие от основного дампа — словишь проблемы с кодировкой на не-ASCII.subject.

                $svc = #{self["Name"].inspect}
                $regBase = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$svc"
                $regParams = "$regBase\\Parameters"
                $dll = $null
                $rawPath = $null

                # 1. Пытаемся достать DLL из Parameters (актуально для svchost)
                if (Test-Path $regParams) {
                  $dll = [Environment]::ExpandEnvironmentVariables(
                    (Get-ItemProperty $regParams).ServiceDll
                  )
                }
                # 2. Если DLL не нашли, ищем ImagePath в базовом ключе реестра
                if (-not $dll -and (Test-Path $regBase)) {
                  $rawPath = (Get-ItemProperty $regBase).ImagePath
                }
                # 3. Если и там нет, идем в WMI
                if (-not $dll -and -not $rawPath) {
                  $rawPath = (Get-CimInstance Win32_Service -Filter "Name='$svc'").PathName
                }
                # 4. Если нашли rawPath (обычно это EXE с аргументами), парсим его один раз
                if (-not $dll -and $rawPath) {
                  if ($rawPath -match '^"([^"]+)"') {
                    $dll = $matches[1]
                  } elseif ($rawPath -match '(?i)^(.*?\.(?:exe|dll|sys))(?=\s|$)') {
                    $dll = $matches[1]
                  } else {
                    throw "Failed to parse unquoted path without known extensions: $rawPath"
                  }
                }

                if (-not $dll) { throw "Failed to find binary path for service: $svc" }
                if (-not (Test-Path $dll -PathType Leaf)) { throw "Binary path found, but file does not exist: $dll" }
                Get-AuthenticodeSignature $dll |
                  Select-Object @{N='Status';E={$_.Status.ToString()}}, Path, @{N='Signer';E={$_.SignerCertificate.Subject}} |
                  ConvertTo-Json -Depth 100
              PS
            ).tap do |signature|
              next if "Valid" == signature["Status"]
              pp signature
              fail "TODO: warn user"
            end
          end
        end

      # @author Qwen
      def enforce startup_type, target_mode
        name = self["Name"].gsub "'", "''"
        unless @real_name
          begin
            @executor.execute_powershell <<~PS
              Set-Service -Name '#{name}' -StartupType #{startup_type}
            PS
          rescue ::Nakicommon::Rake::SHException
            raise unless $!.stderr.end_with? ": Access is denied\r\n"
            @executor.execute_powershell <<~PS
              $RegPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\#{@real_name}"
              Set-ItemProperty -Path $RegPath -Name 'Start' -Value #{target_mode} -Type DWord
            PS
          end
        else
          @executor.execute_powershell <<~PS
            $RegPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\#{@real_name}"
            Set-ItemProperty -Path $RegPath -Name "Start" -Value #{target_mode} -Type DWord
          PS
          @executor.execute_powershell <<~PS if 4 == target_mode
            $RegPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\#{@real_name}"
            Set-ItemProperty -Path $RegPath -Name "UserServiceFlags" -Value 0 -Type DWord
          PS
        end
        return unless 4 == target_mode
        return if "Stopped" == data["State"]
        begin
          @executor.execute_powershell <<~PS
            Stop-Service -Name '#{name}' -Force
          PS
        rescue ::Nakicommon::Rake::SHException
          raise unless $!.stderr.end_with? ": Cannot open WinHttpAutoProxySvc service on computer '.'.\r\n"
          # Cannot open здесь означает, что упал именно OpenService — SCM не дал ручку на сервис с правом SERVICE_STOP. Это вопрос DACL сервиса/токена, а не того, что он остановлен. То есть даже с правами админа через SSH этот конкретный сервис открыть для управления не удаётся. Такое бывает у сетевых/защищённых служб.
          ::STDERR.puts "can't stop #{name}"
        end
      end

    end
      private_constant :Service

      def initialize executor
        processes_count = executor.execute_powershell "(Get-Process).Count"
        used_ram = executor.execute_powershell "$os = Get-CimInstance Win32_OperatingSystem; [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2).ToString([Globalization.CultureInfo]::InvariantCulture)"

        require "yaml"
        known = ::YAML.load_file("known.yaml").each do |entry|
          abort "bad entry #{entry.inspect}" unless [["DisplayName", :recommended_StartMode], ["PathName", :recommended_StartMode], ["Name", :recommended_StartMode], ["real_name", :recommended_StartMode]].include? entry.keys
          abort "bad entry #{entry.inspect}" unless %w{ Auto Manual Disabled }.include? entry[:recommended_StartMode]
        end

        @unknown = []
        @to_auto = []
        @to_manual = []
        @to_disabled = []
        ::JSON.parse(Base64.strict_decode64(
          executor.execute_powershell(<<~PS).gsub(/\s+/, "")
            $json = @(
              Get-CimInstance Win32_Service |
              Select-Object Name, DisplayName, State, StartMode, DelayedAutoStart, StartName, PathName, Description
            ) | ConvertTo-Json -Depth 100
            [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
          PS
        )).tap do |_|
        ::File.write "Win32_Service.#{::Time.now.to_i}.json", ::JSON.pretty_generate(_)
          fail if _.map{ |_| _["Name"] }.uniq!
          fail if _.map{ |_| _["DisplayName"] }.uniq!
      end.filter_map do |_|
        Service.new _, executor unless "Disabled" == _["StartMode"]
      end.tap do |enabled_services|
          @usage = "running services: %s, processes: %s, used RAM: %s GB" % [
            enabled_services.count{ |_| "Running" == _["State"] },
            processes_count,
            used_ram,
          ]
        end.each do |service|
          unless known_rule = known.select do |entry|
            entry.all? do |k, v|
              next true unless k.is_a? ::String
              v === service[k]
            end
          end.assert_one_or_less
            @unknown.push service
          else
            next if known_rule[:recommended_StartMode] == service["StartMode"]
            {
              "Auto" => @to_auto,
              "Manual" => @to_manual,
              "Disabled" => @to_disabled,
            }.fetch(known_rule[:recommended_StartMode]).push service
          end

      end

      end

    def report_short
      [].tap do |report|
        [
          [@to_auto, "Auto"],
          [@to_manual, "Manual"],
          [@to_disabled, "Disabled"],
        ].each do |services, target_mode|
          report.push "services to be switched to #{target_mode}: #{services.size}"
        end
        report.push "unknown services (update known.yaml): #{@unknown.size}" unless @unknown.empty?
        report.push @usage
      end
    end

    def report_long
      [].tap do |report|

      [
          [@to_auto, "Auto"],
          [@to_manual, "Manual"],
          [@to_disabled, "Disabled"],
      ].each do |services, target_mode|
        report.push "services to be switched to #{target_mode}: #{services.size}"
        services.each do |service|
          report.push "  #{service["Name"]} | #{service["DisplayName"]}"
          # report.push "    Description: #{service["Description"]}"
        end
      end
        unless @unknown.empty?
          report.push "unknown services (update known.yaml): #{@unknown.size}"
          @unknown.each do |service|
          report.push "  #{service["Name"]} | #{service["DisplayName"]}"
          report.push "    details: #{service.data}"
          report.push "    signature: #{service.signature}"
          end
        end

        report.push @usage
      end
    end

    def cleanup
      [
        [@to_auto, "Automatic", 2],
        [@to_manual, "Manual", 3],
        [@to_disabled, "Disabled", 4],
      ].each do |services, startup_type, target_mode|
        services.each do |service|
          service.enforce startup_type, target_mode
        end
      end
    end

  end
  private_constant :Services
end
