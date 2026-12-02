require "nakicommon/refinements"
using ::Nakicommon::RefinementArray

module WindowsCleaner
  module Services

    require "json"
    class State

      class Service
        def initialize hash, executor
          @hash = hash
          @executor = executor
        end
        def [](field)
          @hash.fetch field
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

      # TODO: do we really need @services?
      attr_reader :unknown, :to_manual, :to_disabled
      def initialize executor
        @process_count = executor.execute_powershell "(Get-Process).Count"
        @used_ram = executor.execute_powershell "$os = Get-CimInstance Win32_OperatingSystem; [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2).ToString([Globalization.CultureInfo]::InvariantCulture)"

        @services = ::JSON.parse(Base64.strict_decode64(
          executor.execute_powershell(<<~PS).gsub(/\s+/, "")
            $json = @(
              Get-CimInstance Win32_Service |
              Select-Object Name, DisplayName, State, StartMode, DelayedAutoStart, StartName, PathName, Description, Dependencies, DependentServices
            ) | ConvertTo-Json -Depth 100
            [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
          PS
        )).map{ |_| Service.new _, executor }.tap do |_|
          fail if _.map{ |_| _["Name"] }.uniq!
          fail if _.map{ |_| _["DisplayName"] }.uniq!
        end.reject{ |_| "Disabled" == _["StartMode"] }

        require "yaml"
        known = ::YAML.load_file "known.yaml"
        @unknown = []
        @to_manual = []
        @to_disabled = []
        @services.each do |service|
          if known_rule = known.select do |entry|
            entry.all? do |k, v|
              next true unless k.is_a? ::String
              service[k] == v
            end
          end.assert_one_or_less
            next unless known_rule[:recommended_StartMode]
            next if known_rule[:recommended_StartMode] == service["StartMode"]
            next @to_disabled.push service if "Disabled" == known_rule[:recommended_StartMode]
            case [known_rule[:recommended_StartMode], service["StartMode"]]
            when ["Manual", "Auto"]
              @to_manual.push service
            else
              binding.irb
            end
          else
            fail "TODO: print about current process dependencies" if service["Dependencies"]
            fail "TODO: print about current process dependencies" if service["DependentServices"]
            @unknown.push service
          end
        end
      end

      def usage
        "running services: %s, processes: %s, used RAM: %s GB" % [
          @services.count{ |_| "Running" == _["State"] },
          @process_count,
          @used_ram,
        ]
      end

    end
    private_constant :State

    def services
      report = []
      state = State.new self

      unless state.to_manual.empty?
        report.push "services to be switched to Manual: #{state.to_manual.size}"
      end
      state.to_manual.each do |service|
        report.push "  Name: #{service["Name"]}, DisplayName: #{service["DisplayName"]}"
        report.push "    Description: #{service["Description"]}"
      end
      unless state.to_disabled.empty?
        report.push "services to be switched to Disabled: #{state.to_disabled.size}"
      end
      state.to_disabled.each do |service|
        report.push "  Name: #{service["Name"]}, DisplayName: #{service["DisplayName"]}"
        report.push "    Description: #{service["Description"]}"
      end

      unless state.unknown.empty?
        report.push "unknown services (update known.yaml): #{state.unknown.size}"
      end
      state.unknown.each do |service|
        report.push "  Name: #{service["Name"]}"
        report.push "    details: #{service}"
        report.push "    signature: #{service.signature}"
      end

      [report, state.usage].join("\n")
    end
    def services_stop_now
      # services_state
    end
    def services_tweak_StartMode
      # services_state
    end

  end
  private_constant :Services
end
