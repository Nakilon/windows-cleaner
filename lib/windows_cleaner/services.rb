require "nakicommon/refinements"
using ::Nakicommon::RefinementArray

module WindowsCleaner
  class Services

    require "json"

      class Service
        attr_reader :hash
        def initialize hash, executor
          fail if hash.include? "real_name"
          abort "empty \"PathName\" -- delete \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\#{hash["Name"]}\\\" from registry and retry" unless hash["PathName"]
          @executor = executor
          @hash = hash
          case hash["StartName"]
          when nil
            a = hash["Name"][/_[0-9a-e]{5}\z/]
            fail unless a
            b = hash["DisplayName"][/_[0-9a-e]{5}\z/]
            fail unless a == b
            @real_name = $`
          when "Manual",
               "LocalSystem",
               "localSystem",
               "NT AUTHORITY\\LocalService",
               "NT Authority\\LocalService",
               "NT AUTHORITY\\NetworkService",
               "NT Authority\\NetworkService"
            fail if hash["Name"][/_[0-9a-e]{5}\z/]
            fail if hash["DisplayName"][/_[0-9a-e]{5}\z/]
          else
            fail
          end
        end
        def [](field)
          "real_name" == field ? @real_name : @hash.fetch(field)
        end
        def signature
          require "skjvs"
          store = ::SKJVS::OneFile.new "AuthenticodeSignature.jsonl"
          store[self["Name"]] ||= begin
            ::STDERR.puts "inspecting service #{self["Name"].inspect} ..."
            ::JSON.parse(
              @executor.execute_powershell <<~PS
                # (c) Qwen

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
              Select-Object Name, DisplayName, State, StartMode, DelayedAutoStart, StartName, PathName, Description, Dependencies, DependentServices
            ) | ConvertTo-Json -Depth 100
            [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
          PS
        )).tap do |_|
        ::File.write "Win32_Service.#{::Time.now.to_i}.json", ::JSON.pretty_generate(_)
          fail if _.map{ |_| _["Name"] }.uniq!
          fail if _.map{ |_| _["DisplayName"] }.uniq!
      end.filter_map do |_|
        Service.new _, self unless "Disabled" == _["StartMode"]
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
            fail "TODO: print about current process dependencies" if service["Dependencies"]
            fail "TODO: print about current process dependencies" if service["DependentServices"]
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
          report.push "    details: #{service.hash}"
          report.push "    signature: #{service.signature}"
          end
        end

        report.push @usage
      end
    end

  end
  private_constant :Services
end
